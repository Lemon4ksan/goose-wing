// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Layer 7 Reverse Proxy Engine, Hop-by-Hop Header Stripping,
// Forwarded/Via Chaining, Upstream Request Dispatcher,
// Connection Leak Defense, and Backpressure Shield.
// ============================================================================
// Reverse Proxy Gateway (proxy/reverse_proxy.goose, RFC 9110 §7.6, RFC 8297)
// ----------------------------------------------------------------------------
//   in_headers -> filter_and_forward_headers{,_spill} -> serialize_upstream_request
//     -> prepare_proxy_request{,_at} -> acquire upstream -> exchange_prepared_wire
//     -> process_and_filter_upstream_response_headers + capture_upstream_early_hints
//     -> complete_upstream_exchange / abort_proxy_request / StreamRing (16 KiB)
//
// Usage:
//   var rp = proxy::new_reverse_proxy(proxy::LbPolicy.RoundRobin);
//   let _ = rp.cluster.add_upstream_target("10.0.0.1", 8080, 1);
// ============================================================================
namespace wing_proxy;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core;
import http.headers;
import http.client_cert;
import http.early_hints;
import http.forwarded;
import http.status_diagnostics;
import http.incremental;
import net.tcp;
import net.transport;
import net.pool;
import net.upstream_pool;
import http.request;
import http.response;
import wire.h1_exchange;
import security.gcra;
import rfc.http;
import wire.h1;
import tls.types;
import .load_balancer;
import .health_check;
import .internal;
import .headers_internal;
import .stream_relay;
import .h2_upstream;

namespace core = wing_core;
namespace http = wing_http;
namespace net = wing_net;
namespace proxy_internal = wing_proxy_internal;
namespace rfc = wing_rfc;
namespace security = wing_security;
namespace tls = wing_tls;
namespace wire = wing_wire;

const TARGET_NONE: i32 = -1;

// UpgradePolicy controls whether incoming `Upgrade` requests are stripped or permitted
// for WebSocket upgrades (RFC 6455 Section 4.1). Default on `Config` is `Strip`.
enum UpgradePolicy {
    // Strip hop-by-hop `Upgrade` headers and disallow WebSocket tunneling.
    Strip,
    // Permit validated RFC 6455 WebSocket upgrade requests to tunnel through the proxy.
    AllowWebSocket,
}

struct Config {
    strip_hop_by_hop:            bool              = true,
    append_forwarded:            bool              = true,
    emit_rfc7239_forwarded:      bool              = false,
    preserve_host:               bool              = false,
    trust_incoming_xff:          bool              = false,
    trusted_proxy_cidrs:         u8[..64][..8]     = [],
    forward_cache_groups:        bool              = false,
    underscores_in_headers:      bool              = false,
    max_active_conns_per_target: i32               = 1024,
    enable_rate_limiting:        bool              = false,
    rate_limit_rps:              u64               = 100,
    rate_limit_burst:            u64               = 20,
    forward_client_cert:         bool              = false,
    client_cert_der_len:         i32               = 0,
    client_cert_der:             u8[..4096]        = [],
    via_pseudonym:               u8[..32]          = "wing",
    http_version:                u8[..8]           = "HTTP/1.1",
    upgrade_policy:              UpgradePolicy     = UpgradePolicy.Strip,
    max_buffered_body_bytes:     i64               = 1048576,
    backend_url_prefix:          u8[..256]         = [],
    public_url_prefix:           u8[..256]         = [],
    max_retries:                 i32               = 2,
    retry_on_5xx:                bool              = true,
    retry_non_idempotent:        bool              = false,
    max_accel_redirects:         i32               = 4,
    enable_h2_upstream:          bool              = false,
    upstream_tls:                UpstreamTlsConfig = UpstreamTlsConfig { .. },
}

inline fn is_canonical_forwarded_metadata_header(name: const u8[:]) -> bool {
    let n = name.len;
    guard n >= 3 else { return false; }
    let b0 = name[0] | 32;
    if b0 == 'x' {
        guard n >= 9 && name[1] == '-' else { return false; }
        let b2 = name[2] | 32;
        if b2 == 'f' { return n >= 12 && name.starts_with_fold("x-forwarded-"); }
        if b2 == 'r' { return n == 9 && name.eq_ascii_fold("x-real-ip"); }
        if b2 == 'c' { return n == 11 && name.eq_ascii_fold("x-client-ip"); }
        if b2 == 'o' { return n == 24 && name.eq_ascii_fold("x-original-forwarded-for"); }
        return false;
    }
    if b0 == 'c' {
        if n == 11 { return name.eq_ascii_fold("client-cert"); }
        if n == 17 { return name.eq_ascii_fold("client-cert-chain"); }
        if n == 16 { return name.eq_ascii_fold("cf-connecting-ip"); }
        return false;
    }
    if b0 == 'f' { return n == 9 && name.eq_ascii_fold("forwarded"); }
    if b0 == 'v' { return n == 3 && name.eq_ascii_fold("via"); }
    if b0 == 't' { return n == 14 && name.eq_ascii_fold("true-client-ip"); }
    return false;
}

// Identifies untrusted forwarding metadata headers (including underscore variants) to strip.
// RFC 9440 Section 2.4: Processing Rules - incoming Client-Cert fields MUST be removed before forwarding.
// Defense(via-dedup-and-spoof): Strips incoming Via and forwarding metadata before
// inject_via_header_spill appends the chained entry; otherwise raw and chained Via duplicate (RFC
// 9110 Section 7.6.3).
inline fn is_forwarded_metadata_header(name: const u8[:]) -> bool {
    guard name.len >= 3 else { return false; }
    let b0 = name[0] | 32;
    guard b0 == 'x' || b0 == 'c' || b0 == 'f' || b0 == 'v' || b0 == 't' || b0 == 'p' else {
        return false;
    }
    if !name.contains_byte('_') {
        return is_canonical_forwarded_metadata_header(name);
    }
    var folded: u8[..64] = [];
    if name.len <= folded.cap {
        for b in name {
            let _ = folded.try_push(if b == '_' { '-' } else { b });
        }
        if is_canonical_forwarded_metadata_header(folded[..]) {
            return true;
        }
        return folded[..].eq_ascii_fold("proxy-authorization") ||
            folded[..].eq_ascii_fold("proxy-authenticate");
    }
    // Fold the 12-byte prefix even when name.len > 64 so long X_Forwarded_* headers
    // are stripped symmetrically with X-Forwarded-*.
    for b in name[..12] {
        let _ = folded.try_push(if b == '_' { '-' } else { b });
    }
    return folded[..].eq_ascii_fold("x-forwarded-");
}

// RFC 9440 Section 2.4: Client-Cert - encodes validated end-entity DER certificate when configured.
// Defense(client-cert-der-bounds): Clamps client_cert_der_len to client_cert_der.len before
// slicing; mismatched length metadata otherwise triggers a slice bounds abort.
fn append_proxy_client_cert_spill(
    config:      const Config&,
    out_headers: http::HeaderMap&,
    out_arena:   http::OverflowArena&,
) -> bool {
    let cert_der_len = config.client_cert_der_len;
    let actual_der_len = config.client_cert_der.len as i32;
    let eff_der_len = if cert_der_len > 0 { min(cert_der_len, actual_der_len) } else { actual_der_len };
    guard config.forward_client_cert && eff_der_len > 0 && eff_der_len <= http::CLIENT_CERT_MAX_DER_LEN else {
        return true;
    }
    var enc: u8[..8192] = [];
    if http::encode_client_cert(config.client_cert_der[..eff_der_len], enc) {
        return http::append_header_spill(out_headers, out_arena, "Client-Cert", enc[..]);
    }
    return true;
}

fn append_proxy_client_cert_stack(
    config:      const Config&,
    out_headers: http::HeaderMap&,
) -> bool {
    guard config.forward_client_cert else { return true; }
    let cert_der_len = config.client_cert_der_len;
    let actual_der_len = config.client_cert_der.len as i32;
    let eff_der_len = if cert_der_len > 0 { min(cert_der_len, actual_der_len) } else { actual_der_len };
    guard eff_der_len > 0 && eff_der_len <= http::CLIENT_CERT_MAX_DER_LEN else { return true; }
    var enc: u8[..8192] = [];
    if http::encode_client_cert(config.client_cert_der[..eff_der_len], enc) {
        return http::append_header(out_headers, "Client-Cert", enc[..]);
    }
    return true;
}

// ProxyPrepareStatus reports the outcome of preparing and validating an inbound request
// for upstream forwarding. Callers must short-circuit and respond locally on any status
// other than `Ok`.
enum ProxyPrepareStatus {
    // Request headers passed validation and forwarding filters; ready to send upstream.
    Ok,
    // Forwarding loop detected via `Via` / loop guard; reply HTTP 508 Loop Detected.
    LoopDetected508,
    // `Max-Forwards: 0` on TRACE/OPTIONS (RFC 9110 Section 7.6.2); reply locally.
    MaxForwardsZeroLocal,
    // Ingress rate limiter rejected the request; reply HTTP 429 Too Many Requests.
    RateLimited429,
    // Malformed request headers or conflicting framing; reply HTTP 400 Bad Request.
    BadRequest400,
}

fn filter_and_forward_headers_status_impl(
    in_headers:    const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    out_headers:   http::HeaderMap&,
    out_arena:     http::OverflowArena&,
    client_ip:     const u8[:],
    proto:         const u8[:],
    upstream_host: const u8[:],
    config:        const Config&,
    method:        const u8[:],
) -> ProxyPrepareStatus {
    var scan = proxy_internal::ProxyReqScan { .. };
    guard proxy_internal::scan_proxy_request_headers(
        in_headers, spill_entries, spill_raw, config, method, scan,
    ) else { return ProxyPrepareStatus.BadRequest400; }
    http::reset_for_keep_alive(out_headers);
    http::reset_overflow_arena(out_arena);
    var committed = false;
    defer if !committed {
        out_headers.clear();
        http::reset_overflow_arena(out_arena);
    };

    guard proxy_internal::copy_filtered_headers_spill_scanned(
        in_headers, spill_entries, spill_raw, out_headers, out_arena, config, scan, method,
    ) else { return ProxyPrepareStatus.BadRequest400; }

    if config.strip_hop_by_hop && scan.allow_ws {
        guard http::append_header_spill(out_headers, out_arena, "Connection", "Upgrade") &&
            http::append_header_spill(out_headers, out_arena, "Upgrade", "websocket") else {
            return ProxyPrepareStatus.BadRequest400;
        }
    }

    guard append_proxy_client_cert_spill(config, out_headers, out_arena) else {
        return ProxyPrepareStatus.BadRequest400;
    }

    if !config.preserve_host && upstream_host.len > 0 {
        guard http::append_header_spill(out_headers, out_arena, "Host", upstream_host) else {
            return ProxyPrepareStatus.BadRequest400;
        }
    }

    if config.append_forwarded {
        guard proxy_internal::inject_forwarded_metadata_spill(
            out_headers, out_arena, in_headers, spill_entries, spill_raw, client_ip, proto, config,
        ) else { return ProxyPrepareStatus.BadRequest400; }
    }

    let via_status = proxy_internal::inject_via_header_spill(
        out_headers,
        out_arena,
        in_headers,
        spill_entries,
        spill_raw,
        config.via_pseudonym[..],
        config.http_version[..],
    );
    guard via_status == ProxyPrepareStatus.Ok else { return via_status; }
    committed = true;
    return ProxyPrepareStatus.Ok;
}

fn filter_and_forward_headers_impl(
    in_headers:    const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    out_headers:   http::HeaderMap&,
    out_arena:     http::OverflowArena&,
    client_ip:     const u8[:],
    proto:         const u8[:],
    upstream_host: const u8[:],
    config:        const Config&,
    method:        const u8[:],
) -> bool {
    let st = filter_and_forward_headers_status_impl(
        in_headers, spill_entries, spill_raw, out_headers, out_arena,
        client_ip, proto, upstream_host, config, method,
    );
    return st == ProxyPrepareStatus.Ok;
}

// Filters incoming request headers and populates outgoing proxy request headers (stack-only fast path).
fn filter_and_forward_headers(
    in_headers:    const http::HeaderMap&,
    out_headers:   http::HeaderMap&,
    client_ip:     const u8[:],
    proto:         const u8[:],
    upstream_host: const u8[:],
    config:        const Config&,
    method:        const u8[:] = "GET",
) -> bool {
    var scan = proxy_internal::ProxyReqScan { .. };
    guard proxy_internal::scan_proxy_request_headers(
        in_headers, in_headers.entries[..0], "", config, method, scan,
    ) else { return false; }

    http::reset_for_keep_alive(out_headers);
    out_headers.bloom = in_headers.bloom;
    var committed = false;
    defer if !committed { out_headers.clear(); };
    let raw_buf_valid = proxy_internal::is_valid_header_value_swar(in_headers.raw_buf[..]);
    var custom_hash_mask = 0 as u64;

    guard proxy_internal::copy_filtered_entries_stack_fast(
        in_headers, out_headers, config, scan, method, raw_buf_valid, custom_hash_mask,
    ) else { return false; }

    if config.strip_hop_by_hop && scan.allow_ws {
        guard proxy_internal::append_injected_header_fast(
            out_headers, "Connection", "Upgrade", proxy_internal::WK_CONNECTION,
            http::HEADER_FLAG_NON_CACHEABLE, proxy_internal::HASH_HDR_CONNECTION, false, custom_hash_mask,
        ) && proxy_internal::append_injected_header_fast(
            out_headers, "Upgrade", "websocket", proxy_internal::WK_UPGRADE,
            http::HEADER_FLAG_NON_CACHEABLE, proxy_internal::HASH_HDR_UPGRADE, false, custom_hash_mask,
        ) else { return false; }
    }

    if config.forward_client_cert {
        guard append_proxy_client_cert_stack(config, out_headers) else { return false; }
    }

    if !config.preserve_host && upstream_host.len > 0 {
        guard proxy_internal::append_injected_header_fast(
            out_headers, "Host", upstream_host, proxy_internal::WK_HOST, 0,
            proxy_internal::HASH_HDR_HOST, !scan.seen_host, custom_hash_mask,
        ) else { return false; }
    }

    if config.append_forwarded {
        guard proxy_internal::inject_forwarded_metadata_stack_fast(
            out_headers, in_headers, scan, client_ip, proto, config, raw_buf_valid, custom_hash_mask,
        ) else { return false; }
    }

    let via_st = proxy_internal::inject_via_header_stack_fast(
        out_headers, in_headers, scan, config.via_pseudonym[..], config.http_version[..],
        raw_buf_valid, custom_hash_mask,
    );
    guard via_st == ProxyPrepareStatus.Ok else { return false; }
    committed = true;
    return true;
}

// Filters incoming request headers (up to 64 KiB / 512 spill entries) into `out_headers` + `out_arena`.
fn filter_and_forward_headers_spill(
    in_headers:    const http::HeaderMap&,
    in_arena:      const http::OverflowArena&,
    out_headers:   http::HeaderMap&,
    out_arena:     http::OverflowArena&,
    client_ip:     const u8[:],
    proto:         const u8[:],
    upstream_host: const u8[:],
    config:        const Config&,
    method:        const u8[:] = "GET",
) -> bool {
    return filter_and_forward_headers_impl(
        in_headers,
        in_arena.spill_entries[..],
        in_arena.spill_raw[..],
        out_headers,
        out_arena,
        client_ip,
        proto,
        upstream_host,
        config,
        method,
    );
}

inline fn is_common_h1_method(method: const u8[:]) -> bool {
    return method == "GET" || method == "POST" || method == "HEAD" ||
        method == "PUT" || method == "DELETE" || method == "PATCH" || method == "OPTIONS";
}

abortfree inline fn write_wire_req_line<B>(
    out:        B&,
    method:     const u8[:],
    eff_target: const u8[:],
    eff_ver:    const u8[:],
) -> bool {
    let pos = out.len;
    let mlen = method.len;
    let tlen = eff_target.len;
    let vlen = eff_ver.len;
    guard pos >= 0 && mlen >= 0 && tlen >= 0 && vlen >= 0 && pos <= out.cap &&
        mlen <= out.cap - pos && tlen <= out.cap - pos - mlen &&
        vlen + 4 <= out.cap - pos - mlen - tlen else { return false; }
    out.append(method);
    out.push(' ');
    out.append(eff_target);
    out.push(' ');
    out.append(eff_ver);
    out.push('\r');
    out.push('\n');
    return true;
}

inline fn write_wire_req_line(
    out:        u8[>..]&,
    method:     const u8[:],
    eff_target: const u8[:],
    eff_ver:    const u8[:],
) -> bool {
    out.append(method);
    out.push(' ');
    out.append(eff_target);
    out.push(' ');
    out.append(eff_ver);
    out.push('\r');
    out.push('\n');
    return true;
}

abortfree inline fn write_wire_hdr_line<B>(out: B&, name: const u8[:], val: const u8[:]) -> bool {
    let pos = out.len;
    let nlen = name.len;
    let vlen = val.len;
    guard pos >= 0 && nlen >= 0 && vlen >= 0 && pos <= out.cap &&
        nlen <= out.cap - pos && vlen + 4 <= out.cap - pos - nlen else { return false; }
    out.append(name);
    out.push(':');
    out.push(' ');
    out.append(val);
    out.push('\r');
    out.push('\n');
    return true;
}

inline fn write_wire_hdr_line(out: u8[>..]&, name: const u8[:], val: const u8[:]) -> bool {
    out.append(name);
    out.push(':');
    out.push(' ');
    out.append(val);
    out.push('\r');
    out.push('\n');
    return true;
}

abortfree inline fn write_wire_end_and_body<B>(out: B&, body: const u8[:]) -> bool {
    let pos = out.len;
    let blen = body.len;
    guard pos >= 0 && blen >= 0 && pos <= out.cap && blen + 2 <= out.cap - pos else { return false; }
    out.push('\r');
    out.push('\n');
    if blen > 0 {
        out.append(body);
    }
    return true;
}

inline fn write_wire_end_and_body(out: u8[>..]&, body: const u8[:]) -> bool {
    out.append("\r\n");
    if body.len > 0 {
        out.append(body);
    }
    return true;
}

abortfree inline fn write_wire_via_line<B>(
    out:     B&,
    ex_t:    const u8[:],
    has_ex:  bool,
    ver_str: const u8[:],
    ps_t:    const u8[:],
    has_ps:  bool,
) -> bool {
    let pos = out.len;
    let ex_len = if has_ex { ex_t.len } else { 0 };
    let sep_len: i64 = if has_ex && has_ps { 2 } else { 0 };
    let ps_len = if has_ps { ver_str.len + 1 + ps_t.len } else { 0 };
    guard pos >= 0 && ex_len >= 0 && ps_len >= 0 && pos <= out.cap &&
        ex_len + sep_len + ps_len + 7 <= out.cap - pos else { return false; }
    out.append("Via: ");
    if has_ex { out.append(ex_t); }
    if has_ex && has_ps {
        out.push(',');
        out.push(' ');
    }
    if has_ps {
        out.append(ver_str);
        out.push(' ');
        out.append(ps_t);
    }
    out.push('\r');
    out.push('\n');
    return true;
}

inline fn write_wire_via_line(
    out:     u8[>..]&,
    ex_t:    const u8[:],
    has_ex:  bool,
    ver_str: const u8[:],
    ps_t:    const u8[:],
    has_ps:  bool,
) -> bool {
    out.append("Via: ");
    if has_ex { out.append(ex_t); }
    if has_ex && has_ps { out.append(", "); }
    if has_ps {
        out.append(ver_str);
        out.push(' ');
        out.append(ps_t);
    }
    out.append("\r\n");
    return true;
}

struct UpstreamSerializeFlags {
    has_host:      bool = false,
    has_cl:        bool = false,
    has_te:        bool = false,
    raw_buf_valid: bool = false,
    cl_val:        i64  = -1,
}

inline fn emit_one_serialized_header<B>(
    headers: const http::HeaderMap&,
    e:       const http::HeaderEntry&,
    flags:   UpstreamSerializeFlags&,
    out:     B&,
) -> bool {
    let name = http::entry_name(headers, e);
    let val = http::entry_value(headers, e);
    let wk = e.well_known_id;
    guard (wk < 63 || http::is_valid_header_name(name)) &&
        (flags.raw_buf_valid || proxy_internal::is_valid_header_value_swar(val)) else { return false; }
    if wk <= proxy_internal::WK_TRANSFER_ENCODING {
        if wk == proxy_internal::WK_HOST {
            guard !flags.has_host && proxy_internal::is_valid_h1_host_value_fast(val.trim_lws()) else {
                return false;
            }
            flags.has_host = true;
        } else if wk == proxy_internal::WK_CONTENT_LENGTH {
            guard !flags.has_te && !flags.has_cl else { return false; }
            let trimmed_cl = val.trim_lws();
            let parsed_cl, ok_cl = trimmed_cl.parse_i64_dec();
            let _, ok_u = trimmed_cl.parse_u64_dec();
            guard ok_cl && ok_u && parsed_cl >= 0 else { return false; }
            flags.has_cl = true;
            flags.cl_val = parsed_cl;
        } else if wk == proxy_internal::WK_TRANSFER_ENCODING {
            guard !flags.has_cl && !flags.has_te && http::validate_transfer_encoding_value(val) else {
                return false;
            }
            flags.has_te = true;
        }
    }
    return write_wire_hdr_line(out, name, val);
}

// Formats upstream wire HTTP/1.1 request buffer ready for transmission.
fn serialize_upstream_request<B>(
    method:       const u8[:],
    uri:          const u8[:],
    headers:      const http::HeaderMap&,
    body:         const u8[:],
    out:          B&,
    http_version: const u8[:] = "HTTP/1.1",
) -> bool {
    out.clear();
    let eff_target = if uri.len > 0 { uri } else { "/" };
    let eff_ver = if http_version.len > 0 { http_version } else { "HTTP/1.1" };
    let valid_ver = eff_ver == "HTTP/1.1" || eff_ver == "HTTP/1.0";
    let is_connect = method.len == 7 && method.eq_ascii_fold("CONNECT");
    guard (is_common_h1_method(method) || http::is_valid_header_name(method)) &&
        proxy_internal::is_valid_h1_request_target_fast(eff_target) &&
        valid_ver &&
        (!is_connect || (body.len == 0 && wire::is_valid_h1_authority_target(eff_target))) else {
        return false;
    }

    var committed = false;
    defer if !committed { out.clear(); };
    guard write_wire_req_line(out, method, eff_target, eff_ver) else { return false; }

    var flags = UpstreamSerializeFlags {
        raw_buf_valid: proxy_internal::is_valid_header_value_swar(headers.raw_buf[..]),
        ..
    };
    for &e in headers.entries {
        guard emit_one_serialized_header(headers, e, flags, out) else { return false; }
    }

    guard !(is_connect && (flags.has_te || flags.has_cl)) else { return false; }
    guard eff_ver != "HTTP/1.1" || flags.has_host else { return false; }
    guard !(eff_ver == "HTTP/1.0" && flags.has_te) else { return false; }
    guard !(flags.has_te && body.len > 0) else { return false; }
    guard !(flags.has_cl && body.len > 0 && flags.cl_val != body.len) else { return false; }
    if !flags.has_cl && !flags.has_te && body.len > 0 {
        var cl_str: u8[..32] = [];
        body.len.format_i64_dec(cl_str);
        guard write_wire_hdr_line(out, "Content-Length", cl_str[..]) else { return false; }
    }
    guard write_wire_end_and_body(out, body) else { return false; }
    committed = true;
    return true;
}

// Formats upstream wire HTTP/1.1 request buffer resolving both stack `HeaderMap` and `OverflowArena`.
// Defense(proxy-serialize-cl-check): Propagates wire serialization bool failure to trigger
// active_conns rollback and rejects Content-Length != body.len before upstream send.
fn serialize_upstream_request_spill<B>(
    method:       const u8[:],
    uri:          const u8[:],
    headers:      const http::HeaderMap&,
    arena:        const http::OverflowArena&,
    body:         const u8[:],
    out:          B&,
    http_version: const u8[:] = "HTTP/1.1",
) -> bool {
    out.clear();
    return wire::encode_h1_request_spill(
        method,
        uri,
        "",
        headers,
        arena,
        body,
        wire::H1HeaderFilterMode.PreserveAll,
        out,
        http_version,
    );
}

// Layer 7 Reverse Proxy Gateway instance managing an UpstreamCluster.
struct ReverseProxy {
    cluster:            UpstreamCluster              = UpstreamCluster { .. },
    warm_upstreams:     net::UpstreamPool            = net::UpstreamPool { .. },
    h2_pool:            H2UpstreamPool               = H2UpstreamPool { .. },
    config:             Config                       = Config { .. },
    ca_store:           tls::TrustStoreHandle        = tls::TrustStoreHandle { .. },
    rate_limiter:       security::GatewayRateLimiter = security::GatewayRateLimiter { .. },
    health_checker:     ClusterHealthChecker         = ClusterHealthChecker { .. },
    total_forwarded:    u64                          = 0,
    total_dropped:      u64                          = 0,
    total_rate_limited: u64                          = 0,
    total_overloaded:   u64                          = 0,
}

fn new_reverse_proxy(policy: LbPolicy = LbPolicy.RoundRobin) -> ReverseProxy {
    return ReverseProxy {
        cluster:      new_upstream_cluster(policy),
        config:       Config { .. },
        rate_limiter: security::new_gateway_rate_limiter(100, 20),
        ..
    };
}

// Completes a dispatched proxy request cleanly, preventing active connection leaks.
fn finish_proxy_request(rp: ReverseProxy&, target_idx: i32, success: bool) {
    guard target_idx >= 0 && target_idx < rp.cluster.targets.len else { return; }
    release_upstream_connection(rp.cluster, target_idx);
    if success {
        record_upstream_success(rp.cluster, target_idx);
    } else {
        record_upstream_failure(rp.cluster, target_idx);
    }
}

// Finalizes an upstream exchange by evaluating the HTTP status code (5xx server errors
// count as upstream failures for circuit breaking) and releasing active connection state.
fn complete_upstream_exchange(
    rp:           ReverseProxy&,
    target_idx:   i32,
    status_code:  i32,
    transport_ok: bool,
    rtt_us:       u32 = 0,
) {
    let ok = transport_ok && status_code >= 100 && status_code < 500;
    finish_proxy_request(rp, target_idx, ok);
    let _ = record_passive_health_outcome(rp.health_checker, rp.cluster, target_idx, ok, rtt_us);
}

// Aborts an in-flight proxy request due to downstream stall, timeout, or network disconnect.
fn abort_proxy_request(rp: ReverseProxy&, target_idx: i32) {
    guard target_idx >= 0 && target_idx < rp.cluster.targets.len else { return; }
    release_upstream_connection(rp.cluster, target_idx);
    record_upstream_failure(rp.cluster, target_idx);
}

// Configures gateway rate limit parameters, keeping Config and GatewayRateLimiter in sync.
fn set_proxy_rate_limit(rp: ReverseProxy&, rps: u64, burst: u64) {
    rp.config.enable_rate_limiting = true;
    rp.config.rate_limit_rps = rps;
    rp.config.rate_limit_burst = burst;
    rp.rate_limiter.config = security::new_gcra_config(rps, burst);
}

// Configures upstream `Location` and `Content-Location` prefix rewriting rules.
fn set_proxy_url_rewrite(
    rp:             ReverseProxy&,
    backend_prefix: const u8[:],
    public_prefix:  const u8[:],
) -> bool {
    let saved_backend = rp.config.backend_url_prefix;
    let saved_public = rp.config.public_url_prefix;
    var committed = false;
    defer if !committed {
        rp.config.backend_url_prefix = saved_backend;
        rp.config.public_url_prefix = saved_public;
    };
    guard rp.config.backend_url_prefix.try_set(backend_prefix) else { return false; }
    guard rp.config.public_url_prefix.try_set(public_prefix) else { return false; }
    committed = true;
    return true;
}

// Configures in-memory DER client credentials for upstream mTLS authentication.
fn set_proxy_upstream_mtls_der(
    rp:        ReverseProxy&,
    cert_der:  const u8[:],
    priv_seed: const u8[32]&,
    key_kind:  tls::PrivateKeyKind,
) -> bool {
    guard cert_der.len > 0 && key_kind != tls::PrivateKeyKind.Unknown else { return false; }
    guard rp.config.upstream_tls.client_cert_der.try_set(cert_der) else { return false; }
    rp.config.upstream_tls.client_priv_seed = priv_seed;
    rp.config.upstream_tls.client_key_kind = key_kind;
    return true;
}

// Configures PEM file paths for upstream mTLS authentication and optional custom CA bundle.
fn set_proxy_upstream_mtls_pem(
    rp:            ReverseProxy&,
    cert_pem_file: const u8[:],
    key_pem_file:  const u8[:],
    ca_pem_file:   const u8[:] = "",
) -> bool {
    guard cert_pem_file.len > 0 && key_pem_file.len > 0 else { return false; }
    let saved = rp.config.upstream_tls;
    var committed = false;
    defer if !committed { rp.config.upstream_tls = saved; };
    guard rp.config.upstream_tls.client_cert_pem_file.try_set(cert_pem_file) &&
        rp.config.upstream_tls.client_key_pem_file.try_set(key_pem_file) else {
        return false;
    }
    if ca_pem_file.len > 0 {
        guard rp.config.upstream_tls.ca_pem_file.try_set(ca_pem_file) else { return false; }
    }
    committed = true;
    return true;
}

// Synchronizes `rp.cluster` targets into `rp.health_checker` and runs one non-blocking probe tick.
fn step_proxy_health_probes(rp: ReverseProxy&, now_ms: u64 = 0) -> i32, i32 {
    let eff_now_ms = if now_ms > 0 { now_ms } else { proxy_internal::current_monotonic_ms() as u64 };
    let _ = sync_cluster_targets_with_health_checker(rp.health_checker, rp.cluster);
    return step_async_health_probes(
        rp.health_checker, rp.cluster, eff_now_ms, rp.ca_store, rp.config.upstream_tls,
    );
}

// Drains H2/TCP upstream pools and zeroizes sensitive upstream mTLS key material.
fn close_reverse_proxy(rp: ReverseProxy&, pool: net::StreamPool&) {
    h2_pool_drain(rp.h2_pool);
    proxy_internal::drain_warm_upstream_pool(rp.warm_upstreams);
    net::drain_stream_pool(pool);
    core::secure_zeroize_32(rp.config.upstream_tls.client_priv_seed);
    rp.config.upstream_tls.client_cert_der.clear();
    core::secure_zeroize_slice(rp.config.client_cert_der[..]);
    rp.config.client_cert_der.clear();
    for &slot in rp.health_checker.slots {
        proxy_internal::cleanup_async_probe_slot(slot);
    }
}

// WirePrepareMode selects whether request wire preparation includes the request body or
// formats headers only (for streaming relays that pump the body separately).
enum WirePrepareMode {
    // Serialize request line, headers, and buffered request body into the output buffer.
    FullRequest,
    // Serialize only request line and headers; caller streams the body afterwards.
    HeadOnly,
}

// HeaderSpillPolicy controls whether filtered proxy headers must stay inside the fixed
// stack `HeaderMap` or may spill into an `http::OverflowArena`.
enum HeaderSpillPolicy {
    // Keep all headers in `HeaderMap`'s fixed stack storage; fail if it overflows.
    StackOnly,
    // Spill excess headers into `http::OverflowArena` when stack storage fills.
    AllowSpill,
}

// RateLimitPolicy tells wire preparation whether to run the gateway rate limiter or skip
// it because the caller already checked rate limits for this request.
enum RateLimitPolicy {
    // Call `check_proxy_ingress_rate_limit` during preparation.
    Enforce,
    // Skip rate-limit enforcement because the caller already performed it.
    AlreadyChecked,
}

inline fn check_proxy_ingress_rate_limit(rp: ReverseProxy&, client_ip: const u8[:], effective_now: u64) -> bool {
    guard rp.config.enable_rate_limiting else {
        return true;
    }
    guard effective_now > 0 else {
        rp.total_dropped = goose_core::add_sat_u64(rp.total_dropped, 1);
        return false;
    }
    let rate_key = if client_ip.len > 0 { client_ip } else { "__empty_ip__" };
    let dec = security::check_gateway_rate_limit(rp.rate_limiter, rate_key, 1, effective_now);
    if !dec.allowed {
        rp.total_rate_limited = goose_core::add_sat_u64(rp.total_rate_limited, 1);
        rp.total_dropped = goose_core::add_sat_u64(rp.total_dropped, 1);
        return false;
    }
    return true;
}

struct ProxyWireReq {
    spill_entries: const http::HeaderEntry[:],
    method:        const u8[:]       = "",
    uri:           const u8[:]       = "",
    spill_raw:     const u8[:]       = "",
    client_ip:     const u8[:]       = "",
    proto:         const u8[:]       = "",
    hash_key:      const u8[:]       = "",
    body:          const u8[:]       = "",
    now_ns:        u64               = 0,
    mode:          WirePrepareMode   = WirePrepareMode.FullRequest,
    spill_policy:  HeaderSpillPolicy = HeaderSpillPolicy.StackOnly,
    rate_policy:   RateLimitPolicy   = RateLimitPolicy.Enforce,
}

struct WireEmitBudget {
    stack_only:    bool = true,
    raw_buf_valid: bool = false,
    hdr_count:     i64  = 0,
    hdr_bytes:     i64  = 0,
    emitted_cl:    bool = false,
    emitted_te:    bool = false,
    emitted_mf:    bool = false,
    has_host:      bool = false,
}

inline fn emit_proxy_wire_header_checked<B>(
    out:    B&,
    name:   const u8[:],
    val:    const u8[:],
    budget: WireEmitBudget&,
) -> bool {
    let clean = val.trim_lws();
    if budget.stack_only {
        let entry_bytes = goose_core::add_sat_i64(name.len, clean.len);
        let next_bytes = goose_core::add_sat_i64(budget.hdr_bytes, entry_bytes);
        guard budget.hdr_count < 128 && entry_bytes <= 2048 && next_bytes <= 8192 else {
            return false;
        }
        budget.hdr_count += 1;
        budget.hdr_bytes = next_bytes;
    }
    return write_wire_hdr_line(out, name, clean);
}

inline fn emit_proxy_wire_header<B>(
    out:    B&,
    name:   const u8[:],
    val:    const u8[:],
    budget: WireEmitBudget&,
) -> bool {
    let clean = val.trim_lws();
    guard proxy_internal::is_valid_header_value_swar(clean) else { return false; }
    return emit_proxy_wire_header_checked(out, name, clean, budget);
}

fn emit_filtered_entries_to_wire<B>(
    entries:       const http::HeaderEntry[:],
    in_headers:    const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    config:        const Config&,
    scan:          const proxy_internal::ProxyReqScan&,
    is_mf_method:  bool,
    budget:        WireEmitBudget&,
    out_wire:      B&,
) -> bool {
    var mf_buf: u8[..24] = [];
    if is_mf_method && scan.mf_hops > 0 {
        (scan.mf_hops - 1).format_u64_dec(mf_buf);
    }
    for &entry in entries {
        let name = http::resolve_entry_name_buf(in_headers.raw_buf[..], spill_raw, entry);
        let val = http::resolve_entry_value_buf(in_headers.raw_buf[..], spill_raw, entry);
        let wk = entry.well_known_id;
        let val_prechecked = budget.raw_buf_valid && entry.reserved == http::HEADER_SRC_STACK;
        if wk < 63 {
            guard val_prechecked || proxy_internal::is_valid_header_value_swar(val) else { return false; }
            if !proxy_internal::should_forward_wk_entry(wk, val, config, scan) { continue; }
            if wk == proxy_internal::WK_HOST {
                budget.has_host = true;
            } else if wk == proxy_internal::WK_TRANSFER_ENCODING {
                budget.emitted_te = true;
            } else if wk == proxy_internal::WK_CONTENT_LENGTH {
                if budget.emitted_cl { continue; }
                var cl_buf: u8[..24] = [];
                scan.first_cl_val.format_i64_dec(cl_buf);
                guard emit_proxy_wire_header_checked(out_wire, name, cl_buf[..], budget) else { return false; }
                budget.emitted_cl = true;
                continue;
            }
            guard emit_proxy_wire_header_checked(out_wire, name, val, budget) else { return false; }
            continue;
        }
        if name.len > 0 && name[0] == ':' {
            if proxy_internal::is_standard_h2_request_pseudo(name) { continue; }
            return false;
        }
        guard http::is_valid_header_name(name) &&
            (val_prechecked || proxy_internal::is_valid_header_value_swar(val)) else { return false; }
        if !proxy_internal::should_forward_custom_entry(
            name, entry.name_hash, in_headers, spill_entries, spill_raw, config, scan, is_mf_method,
        ) {
            continue;
        }
        if is_mf_method && name.len == 12 && (name[0] | 32) == 'm' && name.eq_ascii_fold("max-forwards") {
            if budget.emitted_mf { continue; }
            guard emit_proxy_wire_header_checked(out_wire, "Max-Forwards", mf_buf[..], budget) else {
                return false;
            }
            budget.emitted_mf = true;
            continue;
        }
        guard emit_proxy_wire_header_checked(out_wire, name, val, budget) else { return false; }
    }
    return true;
}

fn emit_proxy_wire_chained_xff_slow<B>(
    in_headers: const http::HeaderMap&,
    req:        const ProxyWireReq&,
    scan:       const proxy_internal::ProxyReqScan&,
    budget:     WireEmitBudget&,
    out_wire:   B&,
) -> bool {
    var existing_xff: u8[..1024] = [];
    var chained:      u8[..1024] = [];
    guard proxy_internal::collect_existing_xff_scanned(
        in_headers, req.spill_entries, req.spill_raw, scan, existing_xff,
    ) && proxy_internal::format_chained_xff(chained, existing_xff[..], req.client_ip) else { return false; }
    return emit_proxy_wire_header(out_wire, "X-Forwarded-For", chained[..], budget);
}

fn emit_proxy_wire_rfc7239_slow<B>(
    config:    const Config&,
    req:       const ProxyWireReq&,
    orig_host: const u8[:],
    budget:    WireEmitBudget&,
    out_wire:  B&,
) -> bool {
    var elem = http::ForwardedElement { .. };
    guard elem.by.try_set(config.via_pseudonym[..]) &&
        proxy_internal::populate_forwarded_for_node(elem, req.client_ip) &&
        elem.host.try_set(orig_host) &&
        elem.proto.try_set(req.proto) else { return false; }
    var fwd_buf: u8[..1024] = [];
    http::format_forwarded_element(elem, fwd_buf);
    guard fwd_buf.len > 0 else { return false; }
    return emit_proxy_wire_header(out_wire, rfc::HEADER_FORWARDED, fwd_buf[..], budget);
}

fn emit_proxy_wire_forwarded<B>(
    in_headers: const http::HeaderMap&,
    req:        const ProxyWireReq&,
    config:     const Config&,
    scan:       const proxy_internal::ProxyReqScan&,
    budget:     WireEmitBudget&,
    out_wire:   B&,
) -> bool {
    guard config.append_forwarded else { return true; }
    let trust_xff = config.trust_incoming_xff && config.trusted_proxy_cidrs.len > 0 &&
        req.client_ip.len > 0 && proxy_internal::is_trusted_proxy_peer(config, req.client_ip);
    if req.client_ip.len > 0 {
        if trust_xff && scan.xff_count > 0 {
            guard emit_proxy_wire_chained_xff_slow(in_headers, req, scan, budget, out_wire) else {
                return false;
            }
        } else {
            guard emit_proxy_wire_header(out_wire, "X-Forwarded-For", req.client_ip, budget) else {
                return false;
            }
        }
    }
    let orig_host = proxy_internal::resolve_scanned_value(
        in_headers, req.spill_entries, req.spill_raw, scan.host_idx,
    );
    if req.proto.len > 0 {
        if req.proto == "https" || req.proto == "http" {
            guard emit_proxy_wire_header_checked(out_wire, "X-Forwarded-Proto", req.proto, budget) else {
                return false;
            }
        } else {
            guard emit_proxy_wire_header(out_wire, "X-Forwarded-Proto", req.proto, budget) else {
                return false;
            }
        }
    }
    let existing_xfh = proxy_internal::resolve_scanned_value(
        in_headers, req.spill_entries, req.spill_raw, scan.xfh_first_idx,
    );
    if trust_xff && existing_xfh.len > 0 {
        guard emit_proxy_wire_header(out_wire, "X-Forwarded-Host", existing_xfh, budget) else { return false; }
    } else if orig_host.len > 0 && !config.preserve_host {
        let host_prechecked = budget.raw_buf_valid &&
            scan.host_idx >= 0 && (scan.host_idx as i64) < in_headers.entries.len;
        if host_prechecked {
            guard emit_proxy_wire_header_checked(out_wire, "X-Forwarded-Host", orig_host, budget) else {
                return false;
            }
        } else {
            guard emit_proxy_wire_header(out_wire, "X-Forwarded-Host", orig_host, budget) else {
                return false;
            }
        }
    }
    if config.emit_rfc7239_forwarded {
        return emit_proxy_wire_rfc7239_slow(config, req, orig_host, budget, out_wire);
    }
    return true;
}

inline fn emit_proxy_wire_head_framing<B>(
    in_headers:    const http::HeaderMap&,
    req:           const ProxyWireReq&,
    eff_ver:       const u8[:],
    scan:          const proxy_internal::ProxyReqScan&,
    needs_zero_cl: bool,
    budget:        WireEmitBudget&,
    out_wire:      B&,
) -> bool {
    if scan.has_te {
        guard !budget.emitted_cl && !eff_ver.eq_ascii_fold("HTTP/1.0") else { return false; }
        guard !budget.emitted_te else { return true; }
        let te_val = proxy_internal::resolve_scanned_value(
            in_headers, req.spill_entries, req.spill_raw, scan.te_idx,
        ).trim_lws();
        guard te_val.len > 0 &&
            emit_proxy_wire_header(out_wire, "Transfer-Encoding", te_val, budget) else { return false; }
        budget.emitted_te = true;
        return true;
    }
    if !budget.emitted_cl && needs_zero_cl {
        guard emit_proxy_wire_header(out_wire, "Content-Length", "0", budget) else { return false; }
        budget.emitted_cl = true;
    }
    return true;
}

fn emit_proxy_wire_framing<B>(
    in_headers: const http::HeaderMap&,
    req:        const ProxyWireReq&,
    eff_ver:    const u8[:],
    scan:       const proxy_internal::ProxyReqScan&,
    budget:     WireEmitBudget&,
    out_wire:   B&,
) -> bool {
    let needs_zero_cl = req.method == "POST" || req.method == "PUT" || req.method == "PATCH";
    if req.mode == WirePrepareMode.HeadOnly {
        return emit_proxy_wire_head_framing(in_headers, req, eff_ver, scan, needs_zero_cl, budget, out_wire);
    }
    guard !budget.emitted_te else { return false; }
    if budget.emitted_cl {
        return scan.first_cl_val == req.body.len;
    }
    if req.body.len == 0 {
        if needs_zero_cl {
            guard emit_proxy_wire_header(out_wire, "Content-Length", "0", budget) else { return false; }
            budget.emitted_cl = true;
        }
        return true;
    }
    var cl_buf: u8[..32] = [];
    req.body.len.format_i64_dec(cl_buf);
    guard emit_proxy_wire_header(out_wire, "Content-Length", cl_buf[..], budget) else { return false; }
    budget.emitted_cl = true;
    return true;
}

fn emit_proxy_wire_client_cert_slow<B>(
    config:   const Config&,
    budget:   WireEmitBudget&,
    out_wire: B&,
) -> bool {
    let cert_der_len = config.client_cert_der_len;
    let actual_der_len = config.client_cert_der.len as i32;
    let eff_der_len = if cert_der_len > 0 { min(cert_der_len, actual_der_len) } else { actual_der_len };
    guard eff_der_len > 0 && eff_der_len <= http::CLIENT_CERT_MAX_DER_LEN else { return true; }
    var enc: u8[..8192] = [];
    if http::encode_client_cert(config.client_cert_der[..eff_der_len], enc) {
        return emit_proxy_wire_header(out_wire, "Client-Cert", enc[..], budget);
    }
    return true;
}

inline fn emit_proxy_wire_client_cert<B>(
    config:   const Config&,
    budget:   WireEmitBudget&,
    out_wire: B&,
) -> bool {
    guard config.forward_client_cert else { return true; }
    return emit_proxy_wire_client_cert_slow(config, budget, out_wire);
}

fn emit_proxy_wire_via_multi<B>(
    rp:         const ReverseProxy&,
    req:        const ProxyWireReq&,
    in_headers: const http::HeaderMap&,
    scan:       const proxy_internal::ProxyReqScan&,
    budget:     WireEmitBudget&,
    out_wire:   B&,
) -> ProxyPrepareStatus {
    var via_val: u8[..1024] = [];
    let via_st = proxy_internal::build_via_header_value(
        in_headers, req.spill_entries, req.spill_raw, scan,
        rp.config.via_pseudonym[..], rp.config.http_version[..], via_val,
    );
    guard via_st == ProxyPrepareStatus.Ok else { return via_st; }
    if via_val.len > 0 {
        guard emit_proxy_wire_header(out_wire, "Via", via_val[..], budget) else {
            return ProxyPrepareStatus.BadRequest400;
        }
    }
    return ProxyPrepareStatus.Ok;
}

fn emit_proxy_wire_via<B>(
    rp:         const ReverseProxy&,
    req:        const ProxyWireReq&,
    in_headers: const http::HeaderMap&,
    scan:       const proxy_internal::ProxyReqScan&,
    budget:     WireEmitBudget&,
    out_wire:   B&,
) -> ProxyPrepareStatus {
    if scan.via_count > 1 {
        return emit_proxy_wire_via_multi(rp, req, in_headers, scan, budget, out_wire);
    }
    let existing = if scan.via_count == 1 {
        proxy_internal::resolve_scanned_value(in_headers, req.spill_entries, req.spill_raw, scan.via_first_idx)
    } else {
        ""
    };
    let pseudonym = rp.config.via_pseudonym[..];
    if existing.len > 0 {
        let via_prechecked = budget.raw_buf_valid &&
            scan.via_first_idx >= 0 && (scan.via_first_idx as i64) < in_headers.entries.len;
        let st = proxy_internal::validate_single_via_existing(existing, pseudonym, via_prechecked);
        guard st == ProxyPrepareStatus.Ok else { return st; }
    }
    let ver_str = if rp.config.http_version[..] == "HTTP/1.1" {
        "1.1"
    } else {
        proxy_internal::via_proto_version(rp.config.http_version[..])
    };
    let has_ex = existing.len > 0;
    let has_ps = pseudonym.len > 0;
    guard has_ex || has_ps else { return ProxyPrepareStatus.Ok; }
    if has_ps {
        let ver_ok = ver_str == "1.1" || ver_str == "1.0" ||
            proxy_internal::is_valid_header_value_swar(ver_str);
        guard ver_str.len + 1 + pseudonym.len <= 64 && ver_ok &&
            proxy_internal::is_valid_header_value_swar(pseudonym) else {
            return ProxyPrepareStatus.BadRequest400;
        }
    }
    let ex_t = if has_ps { existing.trim_lws_start() } else { existing.trim_lws() };
    let ps_t = if has_ps { pseudonym.trim_lws_end() } else { "" };
    let val_len = ex_t.len + (if has_ex && has_ps { 2 } else { 0 }) +
        (if has_ps { ver_str.len + 1 + ps_t.len } else { 0 });
    guard val_len <= 1024 else { return ProxyPrepareStatus.BadRequest400; }
    if budget.stack_only {
        let entry_bytes = goose_core::add_sat_i64(3, val_len);
        let next_bytes = goose_core::add_sat_i64(budget.hdr_bytes, entry_bytes);
        guard budget.hdr_count < 128 && entry_bytes <= 2048 && next_bytes <= 8192 else {
            return ProxyPrepareStatus.BadRequest400;
        }
        budget.hdr_count += 1;
        budget.hdr_bytes = next_bytes;
    }
    guard write_wire_via_line(out_wire, ex_t, has_ex, ver_str, ps_t, has_ps) else {
        return ProxyPrepareStatus.BadRequest400;
    }
    return ProxyPrepareStatus.Ok;
}

fn emit_proxy_wire_injections<B>(
    rp:         const ReverseProxy&,
    req:        const ProxyWireReq&,
    in_headers: const http::HeaderMap&,
    host_buf:   const u8[:],
    scan:       const proxy_internal::ProxyReqScan&,
    budget:     WireEmitBudget&,
    out_wire:   B&,
) -> ProxyPrepareStatus {
    if rp.config.strip_hop_by_hop && scan.allow_ws {
        guard emit_proxy_wire_header_checked(out_wire, "Connection", "Upgrade", budget) &&
            emit_proxy_wire_header_checked(out_wire, "Upgrade", "websocket", budget) else {
            return ProxyPrepareStatus.BadRequest400;
        }
    }
    guard emit_proxy_wire_client_cert(rp.config, budget, out_wire) else {
        return ProxyPrepareStatus.BadRequest400;
    }
    if !rp.config.preserve_host && host_buf.len > 0 {
        guard !budget.has_host && proxy_internal::is_valid_h1_host_value_fast(host_buf.trim_lws()) &&
            emit_proxy_wire_header(out_wire, "Host", host_buf, budget) else {
            return ProxyPrepareStatus.BadRequest400;
        }
        budget.has_host = true;
    }
    guard emit_proxy_wire_forwarded(in_headers, req, rp.config, scan, budget, out_wire) else {
        return ProxyPrepareStatus.BadRequest400;
    }
    return emit_proxy_wire_via(rp, req, in_headers, scan, budget, out_wire);
}

fn build_and_serialize_proxy_wire<B>(
    rp:         const ReverseProxy&,
    target:     const UpstreamTarget&,
    req:        const ProxyWireReq&,
    in_headers: const http::HeaderMap&,
    out_wire:   B&,
) -> ProxyPrepareStatus {
    out_wire.clear();
    var host_buf: u8[..160] = [];
    let up_scheme = if target.use_tls { proxy_internal::UpstreamScheme.Https } else {
        proxy_internal::UpstreamScheme.Http
    };
    guard proxy_internal::format_upstream_authority(
        target.host[..], target.port, up_scheme, rp.config.preserve_host, host_buf,
    ) else { return ProxyPrepareStatus.BadRequest400; }

    var scan = proxy_internal::ProxyReqScan { .. };
    guard proxy_internal::scan_proxy_request_headers(
        in_headers, req.spill_entries, req.spill_raw, rp.config, req.method, scan,
    ) else { return ProxyPrepareStatus.BadRequest400; }

    let is_mf_method = req.method.len >= 5 &&
        (req.method.eq_ascii_fold("TRACE") || req.method.eq_ascii_fold("OPTIONS"));
    if is_mf_method {
        guard !scan.mf_bad else { return ProxyPrepareStatus.BadRequest400; }
        // RFC 9110 Section 7.6.2: Max-Forwards - MUST NOT forward the request when Max-Forwards is zero.
        guard !(scan.mf_found && scan.mf_hops == 0) else {
            return ProxyPrepareStatus.MaxForwardsZeroLocal;
        }
    }

    let wire_body = if req.mode == WirePrepareMode.HeadOnly { "" } else { req.body };
    let eff_target = if req.uri.len > 0 { req.uri } else { "/" };
    let eff_ver = if rp.config.http_version.len > 0 { rp.config.http_version[..] } else { "HTTP/1.1" };
    let valid_ver = eff_ver == "HTTP/1.1" || eff_ver == "HTTP/1.0";
    let is_connect = req.method.len == 7 && req.method.eq_ascii_fold("CONNECT");
    guard (is_common_h1_method(req.method) || http::is_valid_header_name(req.method)) &&
        proxy_internal::is_valid_h1_request_target_fast(eff_target) &&
        valid_ver &&
        (!is_connect || (wire_body.len == 0 && wire::is_valid_h1_authority_target(eff_target))) else {
        return ProxyPrepareStatus.BadRequest400;
    }

    var committed = false;
    defer if !committed { out_wire.clear(); };
    guard write_wire_req_line(out_wire, req.method, eff_target, eff_ver) else {
        return ProxyPrepareStatus.BadRequest400;
    }

    var budget = WireEmitBudget {
        stack_only:    req.spill_policy == HeaderSpillPolicy.StackOnly,
        raw_buf_valid: proxy_internal::is_valid_header_value_swar(in_headers.raw_buf[..]),
        ..
    };
    guard emit_filtered_entries_to_wire(
        in_headers.entries[..], in_headers, req.spill_entries, req.spill_raw,
        rp.config, scan, is_mf_method, budget, out_wire,
    ) else { return ProxyPrepareStatus.BadRequest400; }
    if req.spill_entries.len > 0 {
        guard emit_filtered_entries_to_wire(
            req.spill_entries, in_headers, req.spill_entries, req.spill_raw,
            rp.config, scan, is_mf_method, budget, out_wire,
        ) else { return ProxyPrepareStatus.BadRequest400; }
    }

    let inj_st = emit_proxy_wire_injections(rp, req, in_headers, host_buf[..], scan, budget, out_wire);
    guard inj_st == ProxyPrepareStatus.Ok else { return inj_st; }
    guard emit_proxy_wire_framing(in_headers, req, eff_ver, scan, budget, out_wire) else {
        return ProxyPrepareStatus.BadRequest400;
    }
    guard !(is_connect && (budget.emitted_te || budget.emitted_cl)) else {
        return ProxyPrepareStatus.BadRequest400;
    }
    guard eff_ver != "HTTP/1.1" || budget.has_host else { return ProxyPrepareStatus.BadRequest400; }
    guard write_wire_end_and_body(out_wire, wire_body) else {
        return ProxyPrepareStatus.BadRequest400;
    }
    committed = true;
    return ProxyPrepareStatus.Ok;
}

// Defense(proxy-drop-metric): Rolls back active_conns, clears out_wire, and increments
// total_dropped via defer on failure after target selection; otherwise aborted prepares leak
// active_conns and drift telemetry.
fn prepare_proxy_wire_impl<B>(
    rp:         ReverseProxy&,
    req:        const ProxyWireReq&,
    in_headers: const http::HeaderMap&,
    out_wire:   B&,
) -> i32, ProxyPrepareStatus {
    if req.mode == WirePrepareMode.FullRequest &&
        rp.config.max_buffered_body_bytes > 0 &&
        req.body.len > rp.config.max_buffered_body_bytes {
        rp.total_dropped = goose_core::add_sat_u64(rp.total_dropped, 1);
        out_wire.clear();
        return TARGET_NONE, ProxyPrepareStatus.BadRequest400;
    }
    if req.rate_policy == RateLimitPolicy.Enforce {
        let effective_now = if req.now_ns > 0 { req.now_ns } else { core::as_nanos(core::monotonic_now()) };
        guard check_proxy_ingress_rate_limit(rp, req.client_ip, effective_now) else {
            return TARGET_NONE, ProxyPrepareStatus.RateLimited429;
        }
    }

    let target_idx, ok = select_upstream_with_key(rp.cluster, req.hash_key);
    guard ok && target_idx >= 0 && target_idx < rp.cluster.targets.len else {
        rp.total_dropped = goose_core::add_sat_u64(rp.total_dropped, 1);
        return TARGET_NONE, ProxyPrepareStatus.BadRequest400;
    }
    var committed = false;
    defer if !committed {
        release_upstream_connection(rp.cluster, target_idx);
        rp.total_dropped = goose_core::add_sat_u64(rp.total_dropped, 1);
        out_wire.clear();
    };

    let target .= rp.cluster.targets[target_idx];
    if proxy_internal::is_target_concurrency_saturated(target, rp.config.max_active_conns_per_target) {
        rp.total_overloaded = goose_core::add_sat_u64(rp.total_overloaded, 1);
        return TARGET_NONE, ProxyPrepareStatus.BadRequest400;
    }

    let prep_st = build_and_serialize_proxy_wire(rp, target, req, in_headers, out_wire);
    guard prep_st == ProxyPrepareStatus.Ok else {
        return TARGET_NONE, prep_st;
    }

    committed = true;
    rp.total_forwarded = goose_core::add_sat_u64(rp.total_forwarded, 1);
    return target_idx, ProxyPrepareStatus.Ok;
}

// Companion to `prepare_proxy_request_with_key_at` returning structured `ProxyPrepareStatus`
// so callers can emit HTTP `508 Loop Detected` on `Via` loop or local `200 OK` on `Max-Forwards: 0`.
fn prepare_proxy_request_with_status_at<B>(
    rp:         ReverseProxy&,
    method:     const u8[:],
    uri:        const u8[:],
    in_headers: const http::HeaderMap&,
    client_ip:  const u8[:],
    proto:      const u8[:],
    hash_key:   const u8[:],
    body:       const u8[:],
    out_wire:   B&,
    now_ns:     u64,
) -> i32, ProxyPrepareStatus {
    let req = ProxyWireReq {
        spill_entries: in_headers.entries[..0],
        method:        method,
        uri:           uri,
        client_ip:     client_ip,
        proto:         proto,
        hash_key:      hash_key,
        body:          body,
        now_ns:        now_ns,
        ..
    };
    return prepare_proxy_wire_impl(rp, req, in_headers, out_wire);
}

// Selects upstream target with optional routing key, applies GCRA rate limiting and
// concurrency backpressure defenses, rewrites headers, and serializes forward wire request.
fn prepare_proxy_request_with_key_at<B>(
    rp:         ReverseProxy&,
    method:     const u8[:],
    uri:        const u8[:],
    in_headers: const http::HeaderMap&,
    client_ip:  const u8[:],
    proto:      const u8[:],
    hash_key:   const u8[:],
    body:       const u8[:],
    out_wire:   B&,
    now_ns:     u64,
) -> i32, bool {
    let req = ProxyWireReq {
        spill_entries: in_headers.entries[..0],
        method:        method,
        uri:           uri,
        client_ip:     client_ip,
        proto:         proto,
        hash_key:      hash_key,
        body:          body,
        now_ns:        now_ns,
        ..
    };
    let idx, st = prepare_proxy_wire_impl(rp, req, in_headers, out_wire);
    return idx, st == ProxyPrepareStatus.Ok;
}

// Selects upstream target with optional routing key and serializes only the HTTP/1.1 request
// head (without body bytes) for zero-copy streaming relay.
fn prepare_proxy_head_with_key_at<B>(
    rp:         ReverseProxy&,
    method:     const u8[:],
    uri:        const u8[:],
    in_headers: const http::HeaderMap&,
    client_ip:  const u8[:],
    proto:      const u8[:],
    hash_key:   const u8[:],
    out_head:   B&,
    now_ns:     u64,
) -> i32, bool {
    let req = ProxyWireReq {
        spill_entries: in_headers.entries[..0],
        method:        method,
        uri:           uri,
        client_ip:     client_ip,
        proto:         proto,
        hash_key:      hash_key,
        now_ns:        now_ns,
        mode:          WirePrepareMode.HeadOnly,
        ..
    };
    let idx, st = prepare_proxy_wire_impl(rp, req, in_headers, out_head);
    return idx, st == ProxyPrepareStatus.Ok;
}

// Selects upstream target with optional routing key and serializes up to 64 KiB request headers
// from `in_headers` + `in_arena` (without body bytes) for zero-copy streaming relay.
fn prepare_proxy_head_with_key_at_spill<B>(
    rp:         ReverseProxy&,
    method:     const u8[:],
    uri:        const u8[:],
    in_headers: const http::HeaderMap&,
    in_arena:   const http::OverflowArena&,
    client_ip:  const u8[:],
    proto:      const u8[:],
    hash_key:   const u8[:],
    out_head:   B&,
    now_ns:     u64,
) -> i32, bool {
    let req = ProxyWireReq {
        spill_entries: in_arena.spill_entries[..],
        method:        method,
        uri:           uri,
        spill_raw:     in_arena.spill_raw[..],
        client_ip:     client_ip,
        proto:         proto,
        hash_key:      hash_key,
        now_ns:        now_ns,
        mode:          WirePrepareMode.HeadOnly,
        spill_policy:  HeaderSpillPolicy.AllowSpill,
        ..
    };
    let idx, st = prepare_proxy_wire_impl(rp, req, in_headers, out_head);
    return idx, st == ProxyPrepareStatus.Ok;
}

// Selects upstream target, applies GCRA rate limiting and concurrency backpressure defenses,
// rewrites headers, and serializes forward wire request.
fn prepare_proxy_request_at<B>(
    rp:         ReverseProxy&,
    method:     const u8[:],
    uri:        const u8[:],
    in_headers: const http::HeaderMap&,
    client_ip:  const u8[:],
    proto:      const u8[:],
    body:       const u8[:],
    out_wire:   B&,
    now_ns:     u64,
) -> i32, bool {
    let req = ProxyWireReq {
        spill_entries: in_headers.entries[..0],
        method:        method,
        uri:           uri,
        client_ip:     client_ip,
        proto:         proto,
        body:          body,
        now_ns:        now_ns,
        ..
    };
    let idx, st = prepare_proxy_wire_impl(rp, req, in_headers, out_wire);
    return idx, st == ProxyPrepareStatus.Ok;
}

// Prepares an upstream wire request using the current monotonic clock timestamp.
fn prepare_proxy_request<B>(
    rp:         ReverseProxy&,
    method:     const u8[:],
    uri:        const u8[:],
    in_headers: const http::HeaderMap&,
    client_ip:  const u8[:],
    proto:      const u8[:],
    body:       const u8[:],
    out_wire:   B&,
) -> i32, bool {
    let now_ns = core::as_nanos(core::monotonic_now());
    return prepare_proxy_request_at(
        rp,
        method,
        uri,
        in_headers,
        client_ip,
        proto,
        body,
        out_wire,
        now_ns,
    );
}

// ---- Zero-Copy Streaming Forwarding & Kernel Splice Eligibility -----------

// TransportKind classifies the proxied connection type for `can_use_kernel_splice` and
// `StreamRelayConfig`. Default on `StreamRelayConfig` is `Unknown`.
enum TransportKind {
    // Unencrypted raw TCP stream; eligible for kernel `splice(2)` when `!is_encrypted`.
    PlainTcp,
    // Plain HTTP/1.1 CONNECT tunnel; eligible for kernel `splice(2)` when `!is_encrypted`.
    Http1Connect,
    // TLS-encrypted stream; must stay in userspace ring buffers.
    Tls,
    // WebSocket tunnel (RFC 6455 XOR masking); must stay in userspace ring buffers.
    WebSocket,
    // WebTransport session (UDP datagrams); must stay in userspace ring buffers.
    WebTransport,
    // Unclassified or unknown transport; rejected by `can_use_kernel_splice`.
    Unknown,
}

// Determines if a proxy tunnel can use kernel pipe forwarding (`splice(2)`).
// Restricted strictly to plain L4 TCP and unencrypted HTTP/1.1 CONNECT tunnels;
// TLS, WebSocket (RFC 6455 §5.3 XOR masking), and WebTransport (UDP datagrams)
// require userspace ring-buffer processing.
fn can_use_kernel_splice(kind: TransportKind, is_encrypted: bool) -> bool {
    guard !is_encrypted else { return false; }
    return kind == TransportKind.PlainTcp || kind == TransportKind.Http1Connect;
}

// Userspace zero-copy ring-buffer view for streaming chunk transfers (Invariant 10 & 13).
struct StreamRing {
    buf:        u8[..16384] = [],
    read_pos:   i64         = 0,
    total_read: u64         = 0,
    total_sent: u64         = 0,
}

// Vends unread slice directly from the streaming ring buffer (Invariant 10).
fn incoming_slice(ring: const StreamRing&) -> const u8[:] {
    let rpos = ring.read_pos;
    guard rpos >= 0 && rpos <= ring.buf.len else { return ""; }
    return ring.buf[rpos..ring.buf.len];
}

// Advances read cursor after downstream/upstream consumption, resetting when fully drained.
fn advance_read(ring: StreamRing&, consumed: i64) -> bool {
    guard consumed >= 0 && ring.read_pos >= 0 && ring.read_pos <= ring.buf.len else { return false; }
    let next_pos = goose_core::add_sat_u64(ring.read_pos as u64, consumed as u64);
    guard next_pos <= (ring.buf.len as u64) else { return false; }
    ring.read_pos = next_pos as i64;
    ring.total_sent = goose_core::add_sat_u64(ring.total_sent, consumed as u64);
    if ring.read_pos == ring.buf.len {
        ring.buf.clear();
        ring.read_pos = 0;
    }
    return true;
}

// Compacts unread tail to index 0 to reclaim contiguous tail capacity.
fn compact_stream_ring(ring: StreamRing&) {
    guard ring.read_pos > 0 else { return; }
    ring.buf.compact_wire_buffer(ring.read_pos);
    ring.read_pos = 0;
}

// Appends incoming payload chunk into the bounded 16 KB ring buffer.
// Enforces Invariant 13: fails closed with explicit `false` on capacity overflow.
fn feed_stream_chunk(ring: StreamRing&, chunk: const u8[:]) -> bool {
    let needed = goose_core::add_sat_u64(ring.buf.len as u64, chunk.len as u64);
    if needed > (ring.buf.cap as u64) {
        compact_stream_ring(ring);
    }
    guard ring.buf.try_append(chunk) else { return false; }
    ring.total_read = goose_core::add_sat_u64(ring.total_read, chunk.len as u64);
    return true;
}

// Transfers a bounded chunk from `src` ring to `dst` ring, applying RFC 6455 Section 5.3
// Client-to-Server Masking when forwarding WebSocket frames in userspace.
fn forward_userspace_stream_chunk(
    src:     StreamRing&,
    dst:     StreamRing&,
    kind:    TransportKind,
    ws_mask: u8[4],
) -> i64, bool {
    let view = incoming_slice(src);
    guard view.len > 0 else { return 0, true; }
    let needed = goose_core::add_sat_u64(dst.buf.len as u64, view.len as u64);
    if needed > (dst.buf.cap as u64) {
        compact_stream_ring(dst);
    }
    guard goose_core::add_sat_u64(dst.buf.len as u64, view.len as u64) <= (dst.buf.cap as u64) else {
        return 0, false;
    }

    if kind == TransportKind.WebSocket {
        // RFC 6455 Section 5.3: Client-to-Server Masking - Octet i of transformed data is XORed with masking-key octet i MOD 4.
        var masked: u8[..16384] = [];
        guard view.len <= masked.cap else { return 0, false; }
        let base_mod = (src.total_sent & 3) as i64;
        for i in view.len {
            let mask_idx = (base_mod + i) & 3;
            masked.push(view[i] ^ ws_mask[mask_idx]);
        }
        guard dst.buf.try_append(masked[..]) else { return 0, false; }
    } else {
        guard dst.buf.try_append(view) else { return 0, false; }
    }

    let n = view.len;
    dst.total_read = goose_core::add_sat_u64(dst.total_read, n as u64);
    let _ = advance_read(src, n);
    return n, true;
}

// ---- Live Pooled Upstream Execution ----------------------------------------

// WireReuse reports whether an upstream connection may be returned to the keep-alive
// pool after an exchange finishes.
enum WireReuse {
    // Close or retire the connection; do not reuse it for another request.
    Close,
    // Exchange ended cleanly and connection may be returned to the pool.
    KeepAlive,
}

// Registers a pre-warmed backend socket into the proxy's `UpstreamPool` for zero-RTT keep-alive reuse.
fn park_proxy_upstream_conn(
    rp:              ReverseProxy&,
    fd:              i64,
    host:            const u8[:],
    port:            u16,
    tls_fingerprint: u64 = 0,
    nik:             u64 = 0,
) -> bool {
    guard fd > 0 && host.len > 0 && port > 0 else { return false; }
    let pool_key = net::new_pool_key(
        net::PoolScheme.Http,
        host,
        port,
        net::new_direct_proxy_chain(),
        net::NetworkAnonymizationKey { .. },
        net::TlsAndDnsPolicy { .. },
    );
    return net::register_upstream_conn(rp.warm_upstreams, fd, pool_key.origin_endpoint, tls_fingerprint, nik);
}

fn exchange_prepared_wire_on_conn(
    conn:       net::PooledConnection&,
    method:     const u8[:],
    wire_req:   const u8[:],
    out_resp:   http::Response&,
    timeout_ms: u32,
) -> WireReuse, bool {
    var eh = http::EarlyHintsResponse { .. };
    return proxy_internal::exchange_prepared_wire_impl(
        conn, method, wire_req, out_resp, eh, proxy_internal::HintCaptureMode.Ignore, timeout_ms,
    );
}

fn exchange_prepared_wire_on_conn_with_hints(
    conn:         net::PooledConnection&,
    method:       const u8[:],
    wire_req:     const u8[:],
    out_upstream: UpstreamResponse&,
    timeout_ms:   u32,
) -> WireReuse, bool {
    var eh = http::EarlyHintsResponse { .. };
    let reuse, ok = proxy_internal::exchange_prepared_wire_impl(
        conn, method, wire_req, out_upstream.resp, eh, proxy_internal::HintCaptureMode.Capture, timeout_ms,
    );
    out_upstream.early_hints = eh;
    out_upstream.has_early_hints = eh.is_valid;
    return reuse, ok;
}

// ---- Upstream `X-Accel-*` Control Headers, `Location` Rewriting & `103` Capture ----

struct UpstreamAccelControl {
    disable_buffering:         bool       = false,
    incremental_preferred:     bool       = false,
    has_accel_expires:         bool       = false,
    accel_expires_sec:         i64        = 0,
    accel_expires_is_absolute: bool       = false,
    limit_rate_bps:            u64        = 0,
    accel_redirect:            u8[..1024] = [],
}

struct UpstreamResponse {
    early_hints:     http::EarlyHintsResponse = http::EarlyHintsResponse { .. },
    has_early_hints: bool                     = false,
    accel:           UpstreamAccelControl     = UpstreamAccelControl { .. },
    resp:            http::Response           = http::Response { .. },
}

// Parses `X-Accel-*` control header values into `accel` (Nginx `ngx_http_upstream_headers_in` parity).
//
// Example:
//   name = "X-Accel-Buffering", val = "no"
//   returns: true (is X-Accel header), accel.disable_buffering = true
fn parse_x_accel_control_header(name: const u8[:], val: const u8[:], accel: UpstreamAccelControl&) -> bool {
    let trimmed = val.trim_lws();
    if name.eq_ascii_fold("x-accel-buffering") {
        if trimmed.eq_ascii_fold("no") {
            accel.disable_buffering = true;
        } else if trimmed.eq_ascii_fold("yes") {
            accel.disable_buffering = false;
        }
        return true;
    }
    if name.eq_ascii_fold("x-accel-expires") {
        if trimmed.eq_ascii_fold("off") {
            accel.has_accel_expires = true;
            accel.accel_expires_sec = 0;
            accel.accel_expires_is_absolute = false;
        } else {
            var is_abs = false;
            var s_slice = trimmed;
            if trimmed.len > 1 && trimmed[0] == '@' {
                is_abs = true;
                s_slice = trimmed[1..];
            }
            let secs, ok = s_slice.parse_u64_dec();
            if ok && secs <= 0x7FFFFFFFFFFFFFFF {
                accel.has_accel_expires = true;
                accel.accel_expires_sec = secs as i64;
                accel.accel_expires_is_absolute = is_abs;
            }
        }
        return true;
    }
    if name.eq_ascii_fold("x-accel-limit-rate") {
        let rate, ok = trimmed.parse_u64_dec();
        if ok {
            accel.limit_rate_bps = rate;
        }
        return true;
    }
    if name.eq_ascii_fold("x-accel-redirect") {
        guard accel.accel_redirect.len == 0 && proxy_internal::is_valid_accel_redirect_target(trimmed) else {
            return false;
        }
        return accel.accel_redirect.try_set(trimmed);
    }
    return name.starts_with_fold("x-accel-");
}

inline fn has_leading_url_scheme(s: const u8[:]) -> bool {
    let sep = goose_core::find(s, "://");
    guard sep > 0 && sep <= s.len && s.len > 0 else { return false; }
    guard goose_core::is_ascii_alpha(s[0]) else { return false; }
    for i in 1..sep {
        guard i >= 0 && i < s.len else { break; }
        let b = s[i];
        guard goose_core::is_ascii_alphanumeric(b) || b == '+' || b == '-' || b == '.' else {
            return false;
        }
    }
    return true;
}

// Defense(proxy-location-control): Rejects raw control/space bytes in rewritten redirects so a
// backend cannot turn stripped tabs into a scheme-relative cross-origin Location (RFC 9110 §10.2.2).
fn try_rewrite_upstream_url<B>(
    url_val:            const u8[:],
    backend_url_prefix: const u8[:],
    public_url_prefix:  const u8[:],
    out:                B&,
) -> const u8[:], bool {
    guard proxy_internal::matches_backend_url_prefix(url_val, backend_url_prefix) else {
        return url_val, true;
    }
    let pfx_len = backend_url_prefix.len;
    guard pfx_len >= 0 && pfx_len <= url_val.len else { return url_val, true; }
    let suffix = url_val[pfx_len..];
    var committed = false;
    defer if !committed { out.clear(); };
    guard out.try_set(public_url_prefix) else { return "", false; }
    guard out.try_append(suffix) else { return "", false; }
    for b in out[..] {
        guard b > 0x20 && b != 0x7F else { return "", false; }
    }
    if !has_leading_url_scheme(out[..]) {
        guard !goose_core::starts_with(out[..], "//") && !goose_core::starts_with(out[..], "/\\")
            && !goose_core::starts_with(out[..], "\\/") && !goose_core::starts_with(out[..], "\\\\") else {
            return "", false;
        }
    }
    committed = true;
    return out[..], true;
}

// Parses `X-Accel-*` control headers, strips hop-by-hop and `X-Accel-*` headers,
// and rewrites `Location` and `Content-Location` prefixes matching `backend_url_prefix`.
fn process_and_filter_upstream_response_headers<B>(
    in_headers:           const http::HeaderMap&,
    backend_url_prefix:   const u8[:],
    public_url_prefix:    const u8[:],
    out_headers:          http::HeaderMap&,
    out_location_buf:     B&,
    accel:                UpstreamAccelControl&,
    forward_cache_groups: bool = false,
) -> bool {
    guard proxy_internal::has_consistent_framing_headers(in_headers) else { return false; }
    out_headers.clear();
    out_location_buf.clear();
    accel = UpstreamAccelControl { .. };
    var committed = false;
    defer if !committed {
        out_headers.clear();
        out_location_buf.clear();
        accel = UpstreamAccelControl { .. };
    };
    if http::is_incremental_requested(in_headers) {
        accel.incremental_preferred = true;
        accel.disable_buffering = true;
    }
    var resp_conn = proxy_internal::ProxyConnTokens { .. };
    proxy_internal::collect_proxy_conn_tokens(in_headers, in_headers.entries[..0], "", resp_conn);
    var first_loc_entry_idx: i64 = -1;
    for entry_idx in in_headers.entries.len {
        guard proxy_internal::filter_single_upstream_response_header_with_conn(
            in_headers,
            entry_idx,
            resp_conn,
            backend_url_prefix,
            public_url_prefix,
            out_headers,
            out_location_buf,
            accel,
            first_loc_entry_idx,
            forward_cache_groups,
        ) else {
            return false;
        }
    }
    committed = true;
    return true;
}

// Captures `Link` headers from an upstream `103 Early Hints` interim response into `out_upstream`.
fn capture_upstream_early_hints(in_resp: const http::Response&, out_upstream: UpstreamResponse&) {
    guard in_resp.status_code == 103 else { return; }
    for &entry in in_resp.headers.entries {
        let name = http::entry_name(in_resp.headers, entry);
        if name.eq_ascii_fold("link") {
            let val = http::entry_value(in_resp.headers, entry);
            if http::parse_link_header(val, out_upstream.early_hints.links) {
                out_upstream.early_hints.is_valid = out_upstream.early_hints.links.len > 0;
                out_upstream.has_early_hints = out_upstream.early_hints.is_valid;
            }
        }
    }
}

fn run_prepared_exchange_on_conn(
    rp:           ReverseProxy&,
    target:       const UpstreamTarget&,
    conn:         net::PooledConnection&,
    method:       const u8[:],
    wire_req:     const u8[:],
    out_upstream: UpstreamResponse&,
    timeout_ms:   u32,
) -> bool, bool, u32 {
    conn.rx_buf.clear();
    let start_inst = core::monotonic_now();
    let reuse, ok_ex = exchange_prepared_wire_on_conn_with_hints(
        conn, method, wire_req, out_upstream, timeout_ms,
    );
    if !ok_ex && out_upstream.resp.headers.entries.len == 0 && out_upstream.resp.body.len == 0 {
        out_upstream.resp.status_code = 0;
    }
    var headers_valid = ok_ex && !out_upstream.resp.had_te_cl_conflict;
    if headers_valid {
        var filtered_hdrs = http::HeaderMap { .. };
        var loc_buf: u8[..512] = [];
        headers_valid = process_and_filter_upstream_response_headers(
            out_upstream.resp.headers,
            rp.config.backend_url_prefix[..],
            rp.config.public_url_prefix[..],
            filtered_hdrs,
            loc_buf,
            out_upstream.accel,
            rp.config.forward_cache_groups,
        );
        if headers_valid {
            out_upstream.resp.headers = filtered_hdrs;
            if out_upstream.has_early_hints {
                out_upstream.resp.early_hints = out_upstream.early_hints;
            }
            var ps_entry = http::ProxyStatusEntry {
                received_status: out_upstream.resp.status_code,
                ..
            };
            let _ = ps_entry.proxy_name.try_set(rp.config.via_pseudonym[..]);
            let _ = ps_entry.next_hop.try_set(target.host[..]);
            var ps_buf: u8[..256] = [];
            http::format_proxy_status(ps_entry, ps_buf);
            out_upstream.resp.set_header("Proxy-Status", ps_buf[..]);
        }
    }
    let sc = out_upstream.resp.status_code;
    let is_tunnel_or_upgrade = (sc == 101) ||
        (method.eq_ascii_fold("CONNECT") && sc >= 200 && sc < 300);
    let can_reuse = headers_valid && !is_tunnel_or_upgrade && reuse == WireReuse.KeepAlive && conn.rx_buf.len == 0;
    let rtt_us = if headers_valid { proxy_internal::calc_probe_rtt_us(start_inst) } else { 0 };
    return headers_valid, can_reuse, rtt_us;
}

inline fn is_idempotent_http_method(method: const u8[:]) -> bool {
    return method.eq_ascii_fold("GET") ||
        method.eq_ascii_fold("HEAD") ||
        method.eq_ascii_fold("PUT") ||
        method.eq_ascii_fold("DELETE") ||
        method.eq_ascii_fold("OPTIONS") ||
        method.eq_ascii_fold("TRACE");
}

fn resolve_h2_authority(
    rp:         const ReverseProxy&,
    target:     const UpstreamTarget&,
    in_headers: const http::HeaderMap&,
    auth_buf:   u8[..160]&,
) -> const u8[:], bool {
    let up_scheme = if target.use_tls { proxy_internal::UpstreamScheme.Https } else {
        proxy_internal::UpstreamScheme.Http
    };
    guard proxy_internal::format_upstream_authority(
        target.host[..], target.port, up_scheme, rp.config.preserve_host, auth_buf,
    ) else { return "", false; }
    let orig_host = http::get_header(in_headers, "Host");
    let authority = if rp.config.preserve_host && orig_host.len > 0 { orig_host } else { auth_buf[..] };
    return authority, true;
}

struct ProxyAttemptCtx {
    method:     const u8[:] = "",
    uri:        const u8[:] = "",
    client_ip:  const u8[:] = "",
    proto:      const u8[:] = "",
    body:       const u8[:] = "",
    timeout_ms: u32         = 5000,
    now_i64:    i64         = 0,
}

fn run_h2_exchange_on_conn(
    rp:           ReverseProxy&,
    pool:         net::StreamPool&,
    target:       const UpstreamTarget&,
    target_idx:   i32,
    conn_id:      i32,
    conn:         net::PooledConnection&,
    in_headers:   const http::HeaderMap&,
    attempt:      const ProxyAttemptCtx&,
    out_upstream: UpstreamResponse&,
) -> bool, bool, u32 {
    let start_inst = core::monotonic_now();
    var auth_buf: u8[..160] = [];
    let authority, ok_auth = resolve_h2_authority(rp, target, in_headers, auth_buf);
    guard ok_auth else { return false, false, 0; }
    let scheme = if target.use_tls { "https" } else if attempt.proto.len > 0 {
        attempt.proto
    } else {
        "http"
    };
    let h2_cfg = H2UpstreamConfig {
        transport:         if target.use_tls { H2UpstreamTransport.H2Tls } else { H2UpstreamTransport.H2c },
        send_proxy_config: rp.config,
        ..
    };

    let req_meta = H2UpstreamReqMeta {
        method:      attempt.method,
        scheme:      scheme,
        authority:   authority,
        path:        attempt.uri,
        client_ip:   attempt.client_ip,
        body:        attempt.body,
        target_host: target.host[..],
        timeout_ms:  attempt.timeout_ms,
    };
    var reuse = WireReuse.Close;
    var ok_ex = false;
    if conn_id > 0 {
        var sess, ok_sess = h2_pool_bind_or_acquire(
            rp.h2_pool, pool, conn_id, conn.created_at_ns, target_idx, h2_cfg,
        );
        guard ok_sess else { return false, false, 0; }
        reuse, ok_ex = h2_upstream_execute_exchange(
            rp.h2_pool, conn_id, sess, conn.transport, req_meta, in_headers, rp.config, out_upstream,
        );
        h2_pool_release_stream(rp.h2_pool, conn_id, reuse == WireReuse.Close);
    } else {
        var sess = h2_upstream_open(h2_cfg);
        guard sess.slot_idx >= 0 else { return false, false, 0; }
        defer h2_upstream_close(sess);
        reuse, ok_ex = h2_upstream_execute_exchange(
            rp.h2_pool, 0, sess, conn.transport, req_meta, in_headers, rp.config, out_upstream,
        );
    }
    let rtt_us = if ok_ex { proxy_internal::calc_probe_rtt_us(start_inst) } else { 0 };
    return ok_ex, reuse == WireReuse.KeepAlive, rtt_us;
}

inline fn release_unpooled_conn(rp: ReverseProxy&, fallback: net::PooledConnection&, warm_fd: i64, can_reuse: bool) {
    if warm_fd > 0 {
        fallback.transport = net::Transport.Disconnected;
        let ev: u32 = if can_reuse { 0 } else { net::EPOLLRDHUP };
        let _ = net::release_upstream_conn(rp.warm_upstreams, warm_fd, ev);
    } else {
        fallback.transport.close();
    }
}

fn execute_unpooled_attempt_on_conn(
    rp:           ReverseProxy&,
    pool:         net::StreamPool&,
    target:       const UpstreamTarget&,
    target_idx:   i32,
    acq:          const proxy_internal::AcquiredUpstreamConn&,
    fallback:     net::PooledConnection&,
    in_headers:   const http::HeaderMap&,
    attempt:      const ProxyAttemptCtx&,
    wire_req:     u8[>..]&,
    out_upstream: UpstreamResponse&,
) -> bool, bool {
    var valid = false;
    var can_reuse = false;
    var rtt_us: u32 = 0;
    let can_retry_stale = acq.reused &&
        (is_idempotent_http_method(attempt.method) || rp.config.retry_non_idempotent);
    if fallback.protocol == net::NegotiatedProtocol.Http2 {
        valid, can_reuse, rtt_us = run_h2_exchange_on_conn(
            rp, pool, target, target_idx, 0, fallback, in_headers, attempt, out_upstream,
        );
        release_unpooled_conn(rp, fallback, acq.warm_fd, can_reuse);
        if can_retry_stale && !valid && out_upstream.resp.status_code == 0 {
            return false, true;
        }
        let rec_st = if valid { out_upstream.resp.status_code } else { 0 };
        complete_upstream_exchange(rp, target_idx, rec_st, valid, rtt_us);
        return valid, true;
    }

    wire_req.clear();
    let wire_spec = ProxyWireReq {
        spill_entries: in_headers.entries[..0],
        method:        attempt.method,
        uri:           attempt.uri,
        client_ip:     attempt.client_ip,
        proto:         attempt.proto,
        body:          attempt.body,
        ..
    };
    let prep_st = build_and_serialize_proxy_wire(rp, target, wire_spec, in_headers, wire_req);
    if prep_st != ProxyPrepareStatus.Ok {
        rp.total_dropped = goose_core::add_sat_u64(rp.total_dropped, 1);
        release_unpooled_conn(rp, fallback, acq.warm_fd, true);
        release_upstream_connection(rp.cluster, target_idx);
        return false, false;
    }
    valid, can_reuse, rtt_us = run_prepared_exchange_on_conn(
        rp, target, fallback, attempt.method, wire_req[..], out_upstream, attempt.timeout_ms,
    );
    release_unpooled_conn(rp, fallback, acq.warm_fd, can_reuse);
    if can_retry_stale && !valid && out_upstream.resp.status_code == 0 {
        return false, true;
    }
    let rec_st = if valid { out_upstream.resp.status_code } else { 0 };
    complete_upstream_exchange(rp, target_idx, rec_st, valid, rtt_us);
    return valid, true;
}

fn execute_pooled_attempt_on_conn(
    rp:           ReverseProxy&,
    pool:         net::StreamPool&,
    target:       const UpstreamTarget&,
    target_idx:   i32,
    acq:          const proxy_internal::AcquiredUpstreamConn&,
    in_headers:   const http::HeaderMap&,
    attempt:      const ProxyAttemptCtx&,
    wire_req:     u8[>..]&,
    out_upstream: UpstreamResponse&,
) -> bool, bool {
    let can_retry_stale = acq.reused &&
        (is_idempotent_http_method(attempt.method) || rp.config.retry_non_idempotent);
    let c_idx = pool.find_connection_index(acq.conn_id);
    guard c_idx >= 0 && c_idx < pool.conns.len else {
        if acq.warm_fd > 0 {
            let _ = net::release_upstream_conn(rp.warm_upstreams, acq.warm_fd, net::EPOLLRDHUP);
        } else {
            pool.close_pooled_connection(acq.conn_id);
        }
        if !can_retry_stale { complete_upstream_exchange(rp, target_idx, 0, false); }
        return false, true;
    }

    var valid = false;
    var can_reuse = false;
    var rtt_us: u32 = 0;
    if pool.conns[c_idx].protocol == net::NegotiatedProtocol.Http2 {
        valid, can_reuse, rtt_us = run_h2_exchange_on_conn(
            rp, pool, target, target_idx, acq.conn_id, pool.conns[c_idx], in_headers, attempt, out_upstream,
        );
    } else {
        wire_req.clear();
        let wire_spec = ProxyWireReq {
            spill_entries: in_headers.entries[..0],
            method:        attempt.method,
            uri:           attempt.uri,
            client_ip:     attempt.client_ip,
            proto:         attempt.proto,
            body:          attempt.body,
            ..
        };
        let prep_st = build_and_serialize_proxy_wire(rp, target, wire_spec, in_headers, wire_req);
        if prep_st != ProxyPrepareStatus.Ok {
            rp.total_dropped = goose_core::add_sat_u64(rp.total_dropped, 1);
            proxy_internal::finalize_proxy_upstream_conn(
                rp, pool, acq.conn_id, c_idx, acq.warm_fd, true, attempt.now_i64,
            );
            release_upstream_connection(rp.cluster, target_idx);
            return false, false;
        }
        guard c_idx >= 0 && c_idx < pool.conns.len else { return false, false; }
        valid, can_reuse, rtt_us = run_prepared_exchange_on_conn(
            rp, target, pool.conns[c_idx], attempt.method, wire_req[..], out_upstream, attempt.timeout_ms,
        );
    }
    proxy_internal::finalize_proxy_upstream_conn(
        rp, pool, acq.conn_id, c_idx, acq.warm_fd, can_reuse, attempt.now_i64,
    );
    if can_retry_stale && !valid && out_upstream.resp.status_code == 0 {
        return false, true;
    }
    let rec_st = if valid { out_upstream.resp.status_code } else { 0 };
    complete_upstream_exchange(rp, target_idx, rec_st, valid, rtt_us);
    return valid, true;
}

fn run_acquired_attempt(
    rp:           ReverseProxy&,
    pool:         net::StreamPool&,
    target:       const UpstreamTarget&,
    target_idx:   i32,
    acq:          const proxy_internal::AcquiredUpstreamConn&,
    fallback:     net::PooledConnection&,
    in_headers:   const http::HeaderMap&,
    attempt:      const ProxyAttemptCtx&,
    wire_req:     u8[>..]&,
    out_upstream: UpstreamResponse&,
) -> bool, bool {
    if acq.conn_id == 0 {
        return execute_unpooled_attempt_on_conn(
            rp, pool, target, target_idx, acq, fallback, in_headers, attempt, wire_req, out_upstream,
        );
    }
    return execute_pooled_attempt_on_conn(
        rp, pool, target, target_idx, acq, in_headers, attempt, wire_req, out_upstream,
    );
}

fn try_single_upstream_target(
    rp:           ReverseProxy&,
    pool:         net::StreamPool&,
    target_idx:   i32,
    in_headers:   const http::HeaderMap&,
    attempt:      const ProxyAttemptCtx&,
    wire_req:     u8[>..]&,
    out_upstream: UpstreamResponse&,
    fallback:     net::PooledConnection&,
) -> bool, bool {
    guard target_idx >= 0 && target_idx < rp.cluster.targets.len else { return false, false; }
    let target .= rp.cluster.targets[target_idx];
    if proxy_internal::is_target_concurrency_saturated(target, rp.config.max_active_conns_per_target) {
        release_upstream_connection(rp.cluster, target_idx);
        rp.total_overloaded = goose_core::add_sat_u64(rp.total_overloaded, 1);
        return false, true;
    }
    for dial_pass in 2 {
        let acq = proxy_internal::acquire_or_dial_upstream_conn(
            pool, rp.warm_upstreams, target, attempt.timeout_ms, attempt.now_i64,
            rp.ca_store, fallback, rp.config, dial_pass > 0,
        );
        if !acq.ok {
            complete_upstream_exchange(rp, target_idx, 0, false);
            return false, true;
        }
        if rp.total_forwarded < goose_core::U64_MAX {
            rp.total_forwarded += 1;
        }
        let valid, prep_ok = run_acquired_attempt(
            rp, pool, target, target_idx, acq, fallback, in_headers, attempt, wire_req, out_upstream,
        );
        guard prep_ok else { return false, false; }
        let allow_reused_retry = is_idempotent_http_method(attempt.method) || rp.config.retry_non_idempotent;
        if valid || out_upstream.resp.status_code > 0 || !acq.reused || !allow_reused_retry {
            return valid, true;
        }
    }
    return false, true;
}

fn execute_hop_with_failover(
    rp:           ReverseProxy&,
    pool:         net::StreamPool&,
    attempt_ctx:  const ProxyAttemptCtx&,
    in_headers:   const http::HeaderMap&,
    hash_key:     const u8[:],
    wire_req:     u8[>..]&,
    out_upstream: UpstreamResponse&,
) -> bool {
    var tried_mask: u32 = 0;
    let max_attempts = goose_core::add_sat_i64(1, max(rp.config.max_retries as i64, 0));
    var has_response = false;
    var fallback_conn = net::PooledConnection { .. };

    for attempt in max_attempts {
        let target_idx, ok_sel = select_untried_upstream_with_key(rp.cluster, hash_key, tried_mask);
        guard ok_sel && target_idx >= 0 && target_idx < rp.cluster.targets.len else { break; }
        tried_mask |= (1 as u32) << (target_idx as u32);
        var attempt_resp = UpstreamResponse { .. };
        let valid, prep_ok = try_single_upstream_target(
            rp, pool, target_idx, in_headers, attempt_ctx, wire_req, attempt_resp, fallback_conn,
        );
        guard prep_ok else { return false; }
        if valid {
            out_upstream = copy(attempt_resp);
            has_response = true;
            if out_upstream.resp.status_code < 500 {
                return true;
            }
        }
        let can_retry = is_idempotent_http_method(attempt_ctx.method) || rp.config.retry_non_idempotent;
        let retry_5xx = !valid || (rp.config.retry_on_5xx && attempt_resp.resp.status_code >= 500);
        guard can_retry && retry_5xx && attempt < max_attempts - 1 else {
            return has_response;
        }
    }
    return has_response;
}

inline fn copy_headers_without_framing(src: const http::HeaderMap&, dst: http::HeaderMap&) {
    dst = http::HeaderMap { .. };
    for &e in src.entries {
        let name = http::entry_name(src, e);
        if name.eq_ascii_fold("content-length") || name.eq_ascii_fold("transfer-encoding") {
            continue;
        }
        let _ = http::append_header(dst, name, http::entry_value(src, e));
    }
}

fn advance_accel_redirect_hop(
    accel_redirect: const u8[:],
    hop:            i64,
    max_redir:      i32,
    redirect_buf:   u8[..1024]&,
    cur_method:     u8[..16]&,
    cur_uri:        u8[..1024]&,
) -> bool, bool {
    if accel_redirect.len == 0 || max_redir == 0 {
        return false, true;
    }
    guard hop < max_redir && redirect_buf.try_set(accel_redirect) else {
        return false, false;
    }
    guard cur_method.try_set("GET") && cur_uri.try_set(redirect_buf[..]) else {
        return false, false;
    }
    return true, true;
}

// Executes a full reverse proxy exchange over `StreamPool`, returning `UpstreamResponse`
// (including `103 Early Hints`, `X-Accel-*` controls, rewritten `Location`, H2 multiplexing, and failover).
fn execute_proxy_exchange_with_key_full(
    rp:           ReverseProxy&,
    pool:         net::StreamPool&,
    method:       const u8[:],
    uri:          const u8[:],
    in_headers:   const http::HeaderMap&,
    client_ip:    const u8[:],
    proto:        const u8[:],
    hash_key:     const u8[:],
    body:         const u8[:],
    out_upstream: UpstreamResponse&,
    timeout_ms:   u32 = 5000,
    now_ns:       u64 = 0,
) -> bool {
    out_upstream = UpstreamResponse { .. };
    guard rp.config.max_buffered_body_bytes <= 0 || body.len <= rp.config.max_buffered_body_bytes else {
        rp.total_dropped = goose_core::add_sat_u64(rp.total_dropped, 1);
        return false;
    }
    let effective_now = if now_ns > 0 { now_ns } else { core::as_nanos(core::monotonic_now()) };
    guard check_proxy_ingress_rate_limit(rp, client_ip, effective_now) else {
        return false;
    }

    let now_i64 = effective_now as i64;
    let max_redir = max(rp.config.max_accel_redirects, 0);
    var cur_method:   u8[..16]   = [];
    var cur_uri:      u8[..1024] = [];
    var redirect_buf: u8[..1024] = [];
    var wire_req:     u8[>..]    = [];
    var cur_headers = http::HeaderMap { .. };
    guard cur_method.try_set(method) && cur_uri.try_set(uri) else { return false; }

    let total_hops = goose_core::add_sat_i64(max_redir, 1);
    for hop in total_hops {
        let attempt_ctx = ProxyAttemptCtx {
            method:     cur_method[..],
            uri:        cur_uri[..],
            client_ip:  client_ip,
            proto:      proto,
            body:       if hop == 0 { body } else { "" },
            timeout_ms: timeout_ms,
            now_i64:    now_i64,
        };
        let ok_hop_exec = if hop == 0 {
            execute_hop_with_failover(
                rp, pool, attempt_ctx, in_headers, hash_key, wire_req, out_upstream,
            )
        } else {
            execute_hop_with_failover(
                rp, pool, attempt_ctx, cur_headers, hash_key, wire_req, out_upstream,
            )
        };
        guard ok_hop_exec else {
            return false;
        }
        let redirected, ok_hop = advance_accel_redirect_hop(
            out_upstream.accel.accel_redirect[..], hop, max_redir, redirect_buf, cur_method, cur_uri,
        );
        if !redirected { return ok_hop; }
        copy_headers_without_framing(in_headers, cur_headers);
    }
    return false;
}

// Executes a full reverse proxy exchange over `StreamPool` using `hash_key` for consistent-hash
// target selection, supporting >16 KiB request bodies, upstream TLS/mTLS/H2, failover, and 103 Early Hints.
fn execute_proxy_exchange_with_key(
    rp:         ReverseProxy&,
    pool:       net::StreamPool&,
    method:     const u8[:],
    uri:        const u8[:],
    in_headers: const http::HeaderMap&,
    client_ip:  const u8[:],
    proto:      const u8[:],
    hash_key:   const u8[:],
    body:       const u8[:],
    out_resp:   http::Response&,
    timeout_ms: u32 = 5000,
    now_ns:     u64 = 0,
) -> bool {
    var up_resp = UpstreamResponse { .. };
    let ok = execute_proxy_exchange_with_key_full(
        rp, pool, method, uri, in_headers, client_ip, proto, hash_key, body, up_resp, timeout_ms, now_ns,
    );
    out_resp = copy(up_resp.resp);
    return ok;
}

// Executes a full reverse proxy exchange over `StreamPool`: selects an upstream target,
// rewrites and serializes the request, acquires or dials a pooled backend connection,
// reads the upstream response, and records health via `complete_upstream_exchange`.
fn execute_proxy_exchange(
    rp:         ReverseProxy&,
    pool:       net::StreamPool&,
    method:     const u8[:],
    uri:        const u8[:],
    in_headers: const http::HeaderMap&,
    client_ip:  const u8[:],
    proto:      const u8[:],
    body:       const u8[:],
    out_resp:   http::Response&,
    timeout_ms: u32 = 5000,
    now_ns:     u64 = 0,
) -> bool {
    return execute_proxy_exchange_with_key(
        rp, pool, method, uri, in_headers, client_ip, proto, "", body, out_resp, timeout_ms, now_ns,
    );
}

// ---- Live Streaming / WebSocket / SSE Bidirectional Proxy Execution --------

fn append_h1_resp_status_line(status_code: i32, out: u8[>..]&) -> bool {
    let pre = rfc::status_line_h1(status_code);
    if pre.len > 0 {
        return out.try_append(pre);
    }
    guard out.try_append("HTTP/1.1 ") else { return false; }
    status_code.format_i64_dec(out);
    guard out.try_append(" ") else { return false; }
    guard out.try_append(rfc::status_phrase(status_code)) else { return false; }
    return out.try_append("\r\n");
}

fn serialize_stream_response_head(
    rp:       const ReverseProxy&,
    target:   const UpstreamTarget&,
    head_res: const UpstreamHeadResult&,
    out_head: u8[>..]&,
) -> bool {
    out_head.clear();
    guard append_h1_resp_status_line(head_res.status_code, out_head) else { return false; }
    for &entry in head_res.headers.entries {
        let name = http::entry_name(head_res.headers, entry);
        let val = http::entry_value(head_res.headers, entry);
        guard out_head.try_append(name) && out_head.try_append(": ") &&
            out_head.try_append(val) && out_head.try_append("\r\n") else {
            return false;
        }
    }
    if head_res.is_chunked && !http::has_header(head_res.headers, "transfer-encoding") {
        guard out_head.try_append("Transfer-Encoding: chunked\r\n") else { return false; }
    }
    var ps_entry = http::ProxyStatusEntry { received_status: head_res.status_code, .. };
    let _ = ps_entry.proxy_name.try_set(rp.config.via_pseudonym[..]);
    let _ = ps_entry.next_hop.try_set(target.host[..]);
    var ps_buf: u8[..256] = [];
    http::format_proxy_status(ps_entry, ps_buf);
    if ps_buf.len > 0 {
        guard out_head.try_append("Proxy-Status: ") &&
            out_head.try_append(ps_buf[..]) &&
            out_head.try_append("\r\n") else {
            return false;
        }
    }
    return out_head.try_append("\r\n");
}

fn send_all_stream_transport(trans: net::Transport&, data: const u8[:], timeout_ms: u32) -> bool {
    let start_inst = core::monotonic_now();
    var off: i64 = 0;
    let data_n = data.len;
    let lim_ms = max(timeout_ms as i64, 1);
    while off >= 0 && off < data_n {
        let n = trans.send(data[off..]);
        if n > 0 {
            off += min(n as i64, data_n - off);
            continue;
        }
        guard n == -2 else { return false; }
        let elapsed = core::as_millis(core::duration_since(core::monotonic_now(), start_inst));
        guard elapsed < lim_ms else { return false; }
        sleep_ms(1);
    }
    return true;
}

fn read_stream_upstream_head(
    rp:         const ReverseProxy&,
    method:     const u8[:],
    upstream_t: net::Transport&,
    client_t:   net::Transport&,
    st:         StreamRelayState&,
    head_rx:    u8[>..]&,
    head_res:   UpstreamHeadResult&,
    timeout_ms: u32,
) -> bool {
    head_rx.clear();
    let start_inst = core::monotonic_now();
    let lim_ms = max(timeout_ms as i64, 1);
    var chunk: u8[4096] = [0; 4096];
    var client_eof = false;
    if !st.req_done {
        configure_nonblocking_if_tcp(client_t);
        configure_nonblocking_if_tcp(upstream_t);
    }

    loop {
        if !st.req_done {
            var body_prog = false;
            guard relay_drain_c2u_to_transport(st, upstream_t, body_prog) else { return false; }
            guard relay_pull_client_into_ring(st, client_t, client_eof, body_prog) else { return false; }
            guard relay_drain_c2u_to_transport(st, upstream_t, body_prog) else { return false; }
        }
        let st_p = parse_upstream_response_head_with_rewrite(
            head_rx[..],
            method,
            rp.config.backend_url_prefix[..],
            rp.config.public_url_prefix[..],
            rp.config.forward_cache_groups,
            head_res,
        );
        if st_p == 1 { return true; }
        if st_p < 0 { return false; }
        let elapsed = core::as_millis(core::duration_since(core::monotonic_now(), start_inst));
        guard elapsed < lim_ms else { return false; }
        let rem = min(lim_ms - elapsed, 0xFFFFFFFF) as u32;
        let wait_ms = if !st.req_done { min(rem, 1) } else { min(rem, 50) };
        let n = upstream_t.recv_slice(chunk[..], wait_ms);
        if n == -2 { continue; }
        guard n > 0 && n <= chunk.len else { return false; }
        guard head_rx.len + n <= MAX_UPSTREAM_HEAD_BYTES else { return false; }
        head_rx.append(chunk[..n]);
    }
    return false;
}

fn resolve_stream_req_body_mode(in_headers: const http::HeaderMap&, is_101: bool) -> StreamBodyMode, i64 {
    if is_101 {
        return StreamBodyMode.RawTunnel, 0;
    }
    if http::has_header(in_headers, "transfer-encoding") {
        return StreamBodyMode.Chunked, 0;
    }
    let cl_raw = http::get_header(in_headers, "content-length").trim_lws();
    if cl_raw.len > 0 {
        let cl_val, ok_cl = http::validate_content_length_value(cl_raw);
        if ok_cl && cl_val >= 0 {
            return StreamBodyMode.FixedLength, cl_val;
        }
    }
    return StreamBodyMode.FixedLength, 0;
}

fn resolve_stream_resp_body_mode(head_res: const UpstreamHeadResult&) -> StreamBodyMode, i64 {
    if head_res.is_upgrade_101 {
        return StreamBodyMode.RawTunnel, 0;
    }
    if head_res.is_chunked {
        return StreamBodyMode.Chunked, 0;
    }
    if head_res.content_length >= 0 {
        return StreamBodyMode.FixedLength, head_res.content_length;
    }
    return StreamBodyMode.UntilEof, 0;
}

inline fn flush_initial_client_bytes(
    upstream_t: net::Transport&,
    data:       const u8[:],
    st:         StreamRelayState&,
    timeout_ms: u32,
) -> bool {
    var off: i64 = 0;
    let data_n = data.len;
    while off >= 0 && off < data_n {
        let acc, ok_c = relay_feed_client(st, data[off..]);
        guard ok_c && acc > 0 && acc <= data_n - off else { return false; }
        off += acc;
        let pending = relay_drain_to_upstream(st);
        if pending.len > 0 {
            guard send_all_stream_transport(upstream_t, pending, timeout_ms) else { return false; }
            let _ = relay_advance_upstream(st, pending.len);
        }
    }
    return true;
}

inline fn flush_initial_upstream_tail(
    client_t:   net::Transport&,
    tail:       const u8[:],
    out_state:  StreamRelayState&,
    timeout_ms: u32,
) -> bool {
    var off: i64 = 0;
    let tail_n = tail.len;
    while off >= 0 && off < tail_n {
        let acc_u, ok_u = relay_feed_upstream(out_state, tail[off..]);
        guard ok_u else { return false; }
        if acc_u == 0 {
            out_state.poisoned = true;
            break;
        }
        guard acc_u > 0 && acc_u <= tail_n - off else { return false; }
        off += acc_u;
        if off < tail_n {
            let pending = relay_drain_to_client(out_state);
            guard pending.len > 0 else { return false; }
            guard send_all_stream_transport(client_t, pending, timeout_ms) else { return false; }
            let _ = relay_advance_client(out_state, pending.len);
        }
    }
    return true;
}

inline fn has_websocket_upgrade_token(hdrs: const http::HeaderMap&) -> bool {
    for &entry in hdrs.entries {
        guard http::entry_name(hdrs, entry).eq_ascii_fold("upgrade") else { continue; }
        var tok = goose_core::make_byte_tokenizer(http::entry_value(hdrs, entry), ',');
        loop {
            let item, ok = goose_core::token_next(tok);
            guard ok else { break; }
            if item.trim_lws().eq_ascii_fold("websocket") {
                return true;
            }
        }
    }
    return false;
}

inline fn send_initial_stream_request(
    upstream_t:      net::Transport&,
    is_ws_req:       bool,
    req_head_wire:   const u8[:],
    client_leftover: const u8[:],
    st:              StreamRelayState&,
    timeout_ms:      u32,
) -> bool {
    guard send_all_stream_transport(upstream_t, req_head_wire, timeout_ms) else { return false; }
    guard client_leftover.len > 0 && !is_ws_req else { return true; }
    return flush_initial_client_bytes(upstream_t, client_leftover, st, timeout_ms);
}

inline fn forward_stream_resp_preamble(
    rp:             const ReverseProxy&,
    target:         const UpstreamTarget&,
    client_t:       net::Transport&,
    in_headers:     const http::HeaderMap&,
    head_res:       const UpstreamHeadResult&,
    resp_head_wire: u8[>..]&,
    timeout_ms:     u32,
) -> bool {
    if head_res.has_early_hints {
        var eh_wire: u8[..2048] = [];
        let no_eh = http::get_header(in_headers, "no-early-hints");
        if http::format_early_hints_http1(head_res.early_hints, no_eh, eh_wire) {
            guard send_all_stream_transport(client_t, eh_wire[..], timeout_ms) else { return false; }
        }
    }
    guard serialize_stream_response_head(rp, target, head_res, resp_head_wire) else { return false; }
    return send_all_stream_transport(client_t, resp_head_wire[..], timeout_ms);
}

inline fn seed_stream_relay_state(
    upstream_t:      net::Transport&,
    client_t:        net::Transport&,
    is_ws_req:       bool,
    head_res:        const UpstreamHeadResult&,
    client_leftover: const u8[:],
    head_rx:         const u8[:],
    out_state:       StreamRelayState&,
    timeout_ms:      u32,
) -> bool {
    if head_res.is_upgrade_101 {
        guard is_ws_req else { return false; }
        out_state.req_mode = StreamBodyMode.RawTunnel;
        out_state.req_remaining = 0;
        out_state.req_done = false;
        if client_leftover.len > 0 {
            guard flush_initial_client_bytes(upstream_t, client_leftover, out_state, timeout_ms) else {
                return false;
            }
        }
    }
    let resp_mode, resp_len = resolve_stream_resp_body_mode(head_res);
    out_state.resp_mode = resp_mode;
    out_state.resp_remaining = if resp_mode == StreamBodyMode.FixedLength { max(resp_len, 0) } else { 0 };
    out_state.resp_done = (resp_mode == StreamBodyMode.FixedLength && out_state.resp_remaining == 0);
    let body_off = head_res.body_offset;
    if body_off >= 0 && body_off < head_rx.len {
        return flush_initial_upstream_tail(client_t, head_rx[body_off..], out_state, timeout_ms);
    }
    return true;
}

fn drive_stream_relay_on_conn(
    rp:              const ReverseProxy&,
    target:          const UpstreamTarget&,
    upstream_t:      net::Transport&,
    client_t:        net::Transport&,
    method:          const u8[:],
    in_headers:      const http::HeaderMap&,
    req_head_wire:   const u8[:],
    client_leftover: const u8[:],
    head_rx:         u8[>..]&,
    resp_head_wire:  u8[>..]&,
    head_res:        UpstreamHeadResult&,
    timeout_ms:      u32,
) -> bool, bool {
    let is_ws_req = proxy_internal::is_valid_websocket_upgrade_headers_slices(
        in_headers, in_headers.entries[..0], "", rp.config, method,
    );
    let req_mode, req_len = resolve_stream_req_body_mode(in_headers, false);
    var st = relay_init(req_mode, req_len, StreamBodyMode.UntilEof, 0);
    guard send_initial_stream_request(
        upstream_t, is_ws_req, req_head_wire, client_leftover, st, timeout_ms,
    ) else { return false, false; }
    guard read_stream_upstream_head(rp, method, upstream_t, client_t, st, head_rx, head_res, timeout_ms) else {
        return false, false;
    }
    if head_res.is_upgrade_101 &&
        (!is_ws_req || rp.config.upgrade_policy != UpgradePolicy.AllowWebSocket ||
         !has_websocket_upgrade_token(head_res.headers)) {
            return false, false;
        }
    if head_res.accel.accel_redirect.len > 0 && rp.config.max_accel_redirects > 0 {
        return true, false;
    }
    guard forward_stream_resp_preamble(
        rp, target, client_t, in_headers, head_res, resp_head_wire, timeout_ms,
    ) else { return false, false; }

    guard seed_stream_relay_state(
        upstream_t, client_t, is_ws_req, head_res, client_leftover, head_rx[..], st, timeout_ms,
    ) else {
        return false, false;
    }
    let t_kind = if head_res.is_upgrade_101 {
        TransportKind.WebSocket
    } else if target.use_tls {
        TransportKind.Tls
    } else {
        TransportKind.PlainTcp
    };
    let relay_cfg = StreamRelayConfig {
        transport_kind:    t_kind,
        is_encrypted:      target.use_tls,
        disable_buffering: head_res.is_sse || head_res.accel.disable_buffering,
        limit_rate_bps:    head_res.accel.limit_rate_bps,
        idle_timeout_ms:   timeout_ms,
    };
    let ok_relay = relay_run_bidirectional(st, client_t, upstream_t, relay_cfg);
    let can_reuse = ok_relay && !st.poisoned && head_res.keep_alive
        && !head_res.is_upgrade_101 && st.req_done && st.resp_done;
    return ok_relay, can_reuse;
}

struct ProxyStreamHopCtx {
    method:          const u8[:] = "",
    uri:             const u8[:] = "",
    client_ip:       const u8[:] = "",
    proto:           const u8[:] = "",
    hash_key:        const u8[:] = "",
    client_leftover: const u8[:] = "",
    timeout_ms:      u32         = 5000,
    effective_now:   u64         = 0,
}

root struct StreamHopScratch {
    head_res:       UpstreamHeadResult = UpstreamHeadResult { .. },
    req_head_wire:  u8[>..]            = [],
    head_rx:        u8[>..]            = [],
    resp_head_wire: u8[>..]            = [],
}

inline fn execute_stream_hop_once(
    rp:         ReverseProxy&,
    pool:       net::StreamPool&,
    client_t:   net::Transport&,
    in_headers: const http::HeaderMap&,
    hop_ctx:    const ProxyStreamHopCtx&,
    scratch:    StreamHopScratch&,
) -> bool {
    scratch.req_head_wire.clear();
    let wire_spec = ProxyWireReq {
        spill_entries: in_headers.entries[..0],
        method:        hop_ctx.method,
        uri:           hop_ctx.uri,
        client_ip:     hop_ctx.client_ip,
        proto:         hop_ctx.proto,
        hash_key:      hop_ctx.hash_key,
        now_ns:        hop_ctx.effective_now,
        mode:          WirePrepareMode.HeadOnly,
        rate_policy:   RateLimitPolicy.AlreadyChecked,
        ..
    };
    let target_idx, prep_st = prepare_proxy_wire_impl(rp, wire_spec, in_headers, scratch.req_head_wire);
    guard prep_st == ProxyPrepareStatus.Ok && target_idx >= 0 && target_idx < rp.cluster.targets.len else {
        return false;
    }

    let target .= rp.cluster.targets[target_idx];
    if !target.use_tls && (target.use_h2 || rp.config.enable_h2_upstream) {
        complete_upstream_exchange(rp, target_idx, 0, false);
        return false;
    }
    var fallback_conn = net::PooledConnection { .. };
    let now_i64 = hop_ctx.effective_now as i64;
    let acq = proxy_internal::acquire_or_dial_upstream_conn(
        pool, rp.warm_upstreams, target, hop_ctx.timeout_ms, now_i64, rp.ca_store, fallback_conn,
        rp.config, false, proxy_internal::UpstreamProtoMode.Http1Only,
    );
    guard acq.ok else {
        complete_upstream_exchange(rp, target_idx, 0, false);
        return false;
    }

    let start_inst = core::monotonic_now();
    var ok_stream = false;
    var can_reuse = false;
    if acq.conn_id == 0 {
        if fallback_conn.protocol == net::NegotiatedProtocol.Http2 {
            release_unpooled_conn(rp, fallback_conn, acq.warm_fd, false);
            complete_upstream_exchange(rp, target_idx, 0, false);
            return false;
        }
        ok_stream, can_reuse = drive_stream_relay_on_conn(
            rp, target, fallback_conn.transport, client_t, hop_ctx.method, in_headers,
            scratch.req_head_wire[..], hop_ctx.client_leftover, scratch.head_rx,
            scratch.resp_head_wire, scratch.head_res, hop_ctx.timeout_ms,
        );
        release_unpooled_conn(rp, fallback_conn, acq.warm_fd, can_reuse);
    } else {
        let c_idx = pool.find_connection_index(acq.conn_id);
        guard c_idx >= 0 && c_idx < pool.conns.len else {
            pool.close_pooled_connection(acq.conn_id);
            complete_upstream_exchange(rp, target_idx, 0, false);
            return false;
        }
        if pool.conns[c_idx].protocol == net::NegotiatedProtocol.Http2 {
            proxy_internal::finalize_proxy_upstream_conn(rp, pool, acq.conn_id, c_idx, acq.warm_fd, true, now_i64);
            complete_upstream_exchange(rp, target_idx, 0, false);
            return false;
        }
        ok_stream, can_reuse = drive_stream_relay_on_conn(
            rp, target, pool.conns[c_idx].transport, client_t, hop_ctx.method, in_headers,
            scratch.req_head_wire[..], hop_ctx.client_leftover, scratch.head_rx,
            scratch.resp_head_wire, scratch.head_res, hop_ctx.timeout_ms,
        );
        proxy_internal::finalize_proxy_upstream_conn(rp, pool, acq.conn_id, c_idx, acq.warm_fd, can_reuse, now_i64);
    }

    let rtt_us = if ok_stream { proxy_internal::calc_probe_rtt_us(start_inst) } else { 0 };
    let rec_st = if scratch.head_res.status_code > 0 { scratch.head_res.status_code } else { 0 };
    complete_upstream_exchange(rp, target_idx, rec_st, ok_stream, rtt_us);
    return ok_stream;
}

// Executes a live streaming, SSE (`text/event-stream`), or WebSocket (`101 Switching Protocols`)
// reverse-proxy exchange over `StreamRelayState` (`StreamRing` + `ChunkFsmDecoder`), honoring
// `UpgradePolicy.AllowWebSocket`, `103 Early Hints`, `Location` rewrites, and `X-Accel-*` controls.
fn execute_proxy_stream_with_key(
    rp:              ReverseProxy&,
    pool:            net::StreamPool&,
    client_t:        net::Transport&,
    method:          const u8[:],
    uri:             const u8[:],
    in_headers:      const http::HeaderMap&,
    client_ip:       const u8[:],
    proto:           const u8[:],
    hash_key:        const u8[:],
    client_leftover: const u8[:] = "",
    timeout_ms:      u32         = 5000,
    now_ns:          u64         = 0,
) -> UpstreamHeadResult, bool {
    var scratch = StreamHopScratch { .. };
    let effective_now = if now_ns > 0 { now_ns } else { core::as_nanos(core::monotonic_now()) };
    guard check_proxy_ingress_rate_limit(rp, client_ip, effective_now) else {
        return scratch.head_res, false;
    }

    let max_redir = max(rp.config.max_accel_redirects, 0);
    var cur_method:   u8[..16]   = [];
    var cur_uri:      u8[..1024] = [];
    var redirect_buf: u8[..1024] = [];
    var cur_headers = http::HeaderMap { .. };
    guard cur_method.try_set(method) && cur_uri.try_set(uri) else { return scratch.head_res, false; }

    let total_hops = goose_core::add_sat_i64(max_redir, 1);
    var hop_ctx = ProxyStreamHopCtx {
        method:          cur_method[..],
        uri:             cur_uri[..],
        client_ip:       client_ip,
        proto:           proto,
        hash_key:        hash_key,
        client_leftover: client_leftover,
        timeout_ms:      timeout_ms,
        effective_now:   effective_now,
    };
    for hop in total_hops {
        hop_ctx.method = cur_method[..];
        hop_ctx.uri = cur_uri[..];
        let ok_hop_exec = if hop == 0 {
            execute_stream_hop_once(rp, pool, client_t, in_headers, hop_ctx, scratch)
        } else {
            hop_ctx.client_leftover = "";
            execute_stream_hop_once(rp, pool, client_t, cur_headers, hop_ctx, scratch)
        };
        guard ok_hop_exec else {
            return scratch.head_res, false;
        }
        let redirected, ok_hop = advance_accel_redirect_hop(
            scratch.head_res.accel.accel_redirect[..], hop, max_redir, redirect_buf, cur_method, cur_uri,
        );
        if !redirected { return scratch.head_res, ok_hop; }
        copy_headers_without_framing(in_headers, cur_headers);
    }
    return scratch.head_res, false;
}

// Convenience wrapper for `execute_proxy_stream_with_key` without an explicit consistent-hash key.
fn execute_proxy_stream(
    rp:              ReverseProxy&,
    pool:            net::StreamPool&,
    client_t:        net::Transport&,
    method:          const u8[:],
    uri:             const u8[:],
    in_headers:      const http::HeaderMap&,
    client_ip:       const u8[:],
    proto:           const u8[:],
    client_leftover: const u8[:] = "",
    timeout_ms:      u32         = 5000,
    now_ns:          u64         = 0,
) -> UpstreamHeadResult, bool {
    return execute_proxy_stream_with_key(
        rp, pool, client_t, method, uri, in_headers, client_ip, proto, "", client_leftover, timeout_ms, now_ns,
    );
}

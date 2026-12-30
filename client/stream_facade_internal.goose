// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal helpers for package client (chunked streaming, contract expansion, and client facade).
// ============================================================================
// Stream & Facade Internals (client/stream_facade_internal.goose)
// ----------------------------------------------------------------------------
//   Chunked FSM: step_chunk_{size_line,data_crlf,trailer} / read_chunk_{chunked,identity}
//   Contracts & profiles: expand_contract_path / apply_contract_query / apply_profile
//   DNS/ECH/Dict: doh_query / discover_{and_cache_}ech_config / decode_dict_body
//
// Usage:
//   let ok = client_internal::is_secure_dict_origin(origin);
// ============================================================================
namespace wing_client_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import rfc.http;
import rfc.dns;
import dns.wire;
import dns.cache;
import dns.doh;
import fingerprint.profile;
import http.headers;
import http.headers.chunked;
import http.json_codec;
import http.request;
import http.response;
import http.compression_dict;
import net.pool;
import net.transport;
import net.happy_eyeballs;
import net.tcp;
import tls.types;
import tls.x509;
import wire.h1_exchange;
import .stream;
import .client;
import .session.verbs;
import .session.dns_dial_internal;
import .session.tls_hop_internal;

namespace client = wing_client;
namespace cookie = wing_cookie;
namespace core = wing_core;
namespace dns = wing_dns;
namespace fingerprint = wing_fingerprint;
namespace http = wing_http;
namespace net = wing_net;
namespace rfc = wing_rfc;
namespace tls = wing_tls;
namespace wire = wing_wire;

// ---- Stream Internal Helpers -----------------------------------------------

fn append_trailer_item(trailers: http::HeaderMap&, name: const u8[:], val: const u8[:]) -> bool {
    guard trailers.entries.len < 16 else { return false; }
    return http::append_header(trailers, name, val);
}

fn set_chunk_decode_error(dec: client::ChunkedStreamDecoder&, err: http::ChunkedDecodeError) -> bool {
    dec.state = client::ChunkedStreamState.Error;
    dec.error_code = err;
    return false;
}

fn step_chunk_size_line(dec: client::ChunkedStreamDecoder&, b: u8) -> bool {
    dec.bytes_consumed_total = goose_core::add_sat_u64(dec.bytes_consumed_total, 1);
    if b == '\n' {
        guard dec.line_buf.len > 0 else {
            return set_chunk_decode_error(dec, http::ChunkedDecodeError.BareLfInChunkSize);
        }
        let last_idx = dec.line_buf.len - 1;
        guard dec.line_buf[last_idx] == '\r' else {
            return set_chunk_decode_error(dec, http::ChunkedDecodeError.BareLfInChunkSize);
        }
        let size_line = dec.line_buf[..last_idx];
        let csize, parse_err = http::parse_chunk_size_hex(size_line);
        guard parse_err == http::ChunkedDecodeError.None else {
            return set_chunk_decode_error(dec, parse_err);
        }
        dec.line_buf.clear();
        dec.expected_chunk_size = csize;

        if csize == 0 {
            dec.state = client::ChunkedStreamState.Trailers;
        } else {
            dec.chunk_bytes_remaining = csize;
            dec.state = client::ChunkedStreamState.ChunkData;
        }
        return true;
    }
    guard dec.line_buf.try_push(b) else {
        return set_chunk_decode_error(dec, http::ChunkedDecodeError.InvalidChunkExtension);
    }
    return true;
}

fn step_chunk_data_crlf(dec: client::ChunkedStreamDecoder&, b: u8) -> bool {
    dec.bytes_consumed_total = goose_core::add_sat_u64(dec.bytes_consumed_total, 1);
    if dec.crlf_step == 0 {
        if b == '\r' {
            dec.crlf_step = 1;
            return true;
        }
        let err = if b == '\n' {
            http::ChunkedDecodeError.BareLfInChunkData
        } else {
            http::ChunkedDecodeError.MalformedChunkEnding
        };
        return set_chunk_decode_error(dec, err);
    }
    if b == '\n' {
        dec.state = client::ChunkedStreamState.ChunkSizeLine;
        dec.crlf_step = 0;
        return true;
    }
    return set_chunk_decode_error(dec, http::ChunkedDecodeError.MalformedChunkEnding);
}

fn process_trailer_line(dec: client::ChunkedStreamDecoder&) -> bool {
    guard dec.line_buf.len > 0 else {
        return set_chunk_decode_error(dec, http::ChunkedDecodeError.BareLfInTrailer);
    }
    let last_idx = dec.line_buf.len - 1;
    guard dec.line_buf[last_idx] == '\r' else {
        return set_chunk_decode_error(dec, http::ChunkedDecodeError.BareLfInTrailer);
    }
    let tr_line = dec.line_buf[..last_idx];

    if tr_line.len == 0 {
        dec.state = client::ChunkedStreamState.Complete;
        dec.line_buf.clear();
        return true;
    }

    let next_count_i64 = goose_core::add_sat_i64(dec.trailer_count, 1);
    let next_bytes = goose_core::add_sat_i64(dec.total_trailer_bytes, tr_line.len);
    let hname, hval_raw, has_col = tr_line.split_once_byte(':');
    guard next_count_i64 <= 16 && next_bytes <= 4096 && has_col && hname.len > 0 else {
        return set_chunk_decode_error(dec, http::ChunkedDecodeError.DisallowedTrailer);
    }

    let hval = hval_raw.trim_lws();
    if !http::is_valid_header_name(hname) || !http::is_valid_header_value(hval) ||
        rfc::is_disallowed_trailer_field(hname) {
        return set_chunk_decode_error(dec, http::ChunkedDecodeError.DisallowedTrailer);
    }

    guard append_trailer_item(dec.trailers, hname, hval) else {
        return set_chunk_decode_error(dec, http::ChunkedDecodeError.DisallowedTrailer);
    }
    dec.trailer_count = next_count_i64 as i32;
    dec.total_trailer_bytes = next_bytes;
    dec.line_buf.clear();
    return true;
}

fn step_chunk_trailer(dec: client::ChunkedStreamDecoder&, b: u8) -> bool {
    dec.bytes_consumed_total = goose_core::add_sat_u64(dec.bytes_consumed_total, 1);
    if b == '\n' {
        return process_trailer_line(dec);
    }
    guard dec.line_buf.try_push(b) else {
        return set_chunk_decode_error(dec, http::ChunkedDecodeError.DisallowedTrailer);
    }
    return true;
}

// Defense(chunked-premature-eof): Marks decoder Error and reader.finished on 0-byte incomplete
// reads (and read_all rolls back partial out); removing loops infinitely and emits truncated
// payloads.
fn read_chunk_chunked<B>(
    reader:    client::StreamReader&,
    max_bytes: i64,
    out:       B&,
) -> client::StreamReadStatus, bool {
    let cur = reader.cursor;
    guard !client::has_error(reader.chunk_decoder) && cur >= 0 && cur <= reader.raw_data.len else {
        reader.finished = true;
        return client::StreamReadStatus.Error, false;
    }

    let prev_len = out.len;
    let limit = if max_bytes > 0 { max_bytes } else { -1 };
    let consumed, ok_dec = client::feed_chunked_stream(
        reader.chunk_decoder,
        reader.raw_data[cur..],
        out,
        limit,
    );
    reader.cursor = goose_core::add_sat_i64(cur, consumed);
    guard ok_dec else {
        reader.finished = true;
        return client::StreamReadStatus.Error, false;
    }

    let emitted_i64 = max(goose_core::sub_sat_i64(out.len, prev_len), 0);
    let emitted = emitted_i64 as u64;
    reader.bytes_read = goose_core::add_sat_u64(reader.bytes_read, emitted);

    let is_eof = client::is_complete(reader.chunk_decoder);
    if is_eof {
        reader.finished = true;
    }
    if emitted > 0 {
        return client::StreamReadStatus.Data, is_eof;
    }
    if is_eof {
        return client::StreamReadStatus.Eof, true;
    }
    // RFC 9112 Section 7.1: Chunked Transfer Coding - Premature EOF before terminating 0-chunk is a framing error.
    reader.chunk_decoder.state = client::ChunkedStreamState.Error;
    reader.finished = true;
    return client::StreamReadStatus.Error, false;
}

fn read_chunk_identity<B>(
    reader:    client::StreamReader&,
    max_bytes: i64,
    remaining: i64,
    out:       B&,
) -> client::StreamReadStatus, bool {
    let cur = reader.cursor;
    guard cur >= 0 && cur <= reader.raw_data.len else {
        reader.finished = true;
        return client::StreamReadStatus.Error, false;
    }
    let rem_slice = reader.raw_data[cur..];
    let want = if max_bytes > 0 { min(remaining, max_bytes) } else { remaining };
    let take = if want <= 0 { 0 } else if want < rem_slice.len { want } else { rem_slice.len };
    guard out.try_append(rem_slice[..take]) else {
        reader.finished = true;
        return client::StreamReadStatus.Error, false;
    }
    reader.cursor = cur + take;
    reader.bytes_read = goose_core::add_sat_u64(reader.bytes_read, take as u64);

    let is_eof = reader.cursor >= reader.raw_data.len;
    if is_eof {
        reader.finished = true;
    }
    return client::StreamReadStatus.Data, is_eof;
}

// ---- Contract Internal Helpers ---------------------------------------------

// Formats path parameter `param_name` from `params` into `out`, rejecting empty values,
// path separators (`/`), query/fragment delimiters (`?`, `#`), and control characters.
// Rolls back `out` on failure.
fn format_path_param_segment<Params, B>(
    param_name: const u8[:],
    params:     const Params&,
    out:        B&,
) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    var seg_buf: u8[..256] = [];
    var matched = false;
    var fmt_ok = false;
    const for <Name, Acc> in fields<Params> {
        if !matched && Name == param_name {
            matched = true;
            fmt_ok = http::format_query_field_val(params.Acc, seg_buf);
        }
    }
    guard matched && fmt_ok && seg_buf.len > 0 else { return false; }
    guard seg_buf[..] != "." && seg_buf[..] != ".." else { return false; }
    for b in seg_buf[..] {
        guard b > 0x20 && b < 0x7F && b != '/' && b != '\\' && b != '?' && b != '#' && b != '%' else {
            return false;
        }
    }
    guard out.try_append(seg_buf[..]) else { return false; }
    committed = true;
    return true;
}

// Expands `:param` placeholders in `path_template` using `params` and appends the path to `out`.
// Rolls back `out` on missing parameters, unsafe characters, or capacity overflow.
fn expand_contract_path<Params, B>(
    path_template: const u8[:],
    params:        const Params&,
    out:           B&,
) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    guard path_template.len > 0 else { return false; }
    var rem = path_template;
    while rem.len > 0 {
        let lit_part, after_colon, has_colon = rem.split_once_byte(':');
        guard out.try_append(lit_part) else { return false; }
        guard has_colon else { break; }
        let param_name, sep, tail = after_colon.partition_byte('/');
        guard param_name.len > 0 && format_path_param_segment(param_name, params, out) else {
            return false;
        }
        if sep.len > 0 {
            guard out.try_push('/') else { return false; }
        }
        rem = tail;
    }
    committed = true;
    return true;
}

// Appends all fields of `query_dto` as query parameters on `req`.
// Rolls back `req.query_params` on capacity overflow.
fn apply_contract_query<Query>(req: http::Request&, query_dto: const Query&) -> bool {
    let saved_len = req.query_params.len;
    var committed = false;
    defer if !committed { req.query_params.resize(saved_len); };
    var all_ok = true;
    const for <Name, Acc> in fields<Query> {
        if all_ok && !http::is_omitted_query_field_val(query_dto.Acc) {
            var val_buf: u8[..256] = [];
            let ok_q = http::format_query_field_val(query_dto.Acc, val_buf) &&
                http::query(req, Name, val_buf[..]);
            all_ok = all_ok && ok_q;
        }
    }
    guard all_ok else { return false; }
    committed = true;
    return true;
}

// ---- Client Facade Internal Helpers (Profile, DoH, ECH, Dictionary) --------

fn build_profile_headers(profile: const fingerprint::ClientProfile&) -> http::HeaderMap {
    var hdrs = http::HeaderMap { .. };
    if profile.user_agent.len > 0 {
        http::set_header(hdrs, "User-Agent", profile.user_agent[..]);
    }
    if profile.accept.len > 0 {
        http::set_header(hdrs, "Accept", profile.accept[..]);
    }
    if profile.accept_encoding.len > 0 {
        http::set_header(hdrs, "Accept-Encoding", profile.accept_encoding[..]);
    }
    if profile.accept_language.len > 0 {
        http::set_header(hdrs, "Accept-Language", profile.accept_language[..]);
    }
    if profile.upgrade_insecure_requests.len > 0 {
        http::set_header(hdrs, "Upgrade-Insecure-Requests", profile.upgrade_insecure_requests[..]);
    }
    for &e in profile.extra_headers.entries {
        let h_name = http::entry_name(profile.extra_headers, e);
        let h_val = http::entry_value(profile.extra_headers, e);
        if h_name.len > 0 {
            http::set_header(hdrs, h_name, h_val);
        }
    }
    return hdrs;
}

fn apply_profile(c: client::Client&, profile: const fingerprint::ClientProfile&) {
    c.profile = profile.kind;
    c.profile_spec = profile;
    c.default_headers = build_profile_headers(profile);
    if c.disable_accept_encoding {
        http::remove_header_by_name(c.default_headers, "Accept-Encoding");
    }
}

fn is_trusted_location_host(session: const client::Session&, host_name: const u8[:]) -> bool {
    return session.trusted_location_hosts.any() { it[..] == "*" || it[..].eq_ascii_fold(host_name) };
}

// Creates an isolated `Client` copying only transport, TLS verification, SSRF policy,
// virtual clock, and mock routes so application credentials, cookies, and interceptors
// do not leak across internal sub-requests (such as RFC 8484 DoH queries).
fn clone_isolated_transport_client(session: const client::Session&) -> client::Client {
    let def_p = fingerprint::wing_default_profile();
    let def_hdrs = build_profile_headers(def_p);
    var proxy_buf: u8[..256] = [];
    let _ = proxy_buf.try_set(session.proxy_url[..]);
    let retained_ts = if tls::trust_store_retain(session.trust_store) {
        session.trust_store
    } else {
        tls::TrustStoreHandle { .. }
    };
    return client::Client {
        profile:                    def_p.kind,
        profile_spec:               def_p,
        proxy_url:                  proxy_buf,
        timeout_ms:                 session.timeout_ms,
        https_only:                 session.https_only,
        default_headers:            def_hdrs,
        ssrf_guard:                 copy(session.ssrf_guard),
        virtual_clock_us:           session.virtual_clock_us,
        mock_routes:                copy(session.mock_routes),
        cache:                      http::Cache { .. },
        enable_cache:               false,
        altsvc:                     http::AltSvcCache { .. },
        enable_altsvc:              true,
        enable_protocol_racing:     true,
        quic_race_delay_ms:         200,
        dict_cache:                 http::DictionaryCache { .. },
        enable_compression_dict:    true,
        pipeline:                   client::InterceptorPipeline { .. },
        wire_pipeline:              wire::default_client_pipeline(),
        hsts:                       copy(session.hsts),
        enable_hsts:                session.enable_hsts,
        pool:                       net::new_stream_pool(),
        enable_cookie_jar:          true,
        trust_store:                retained_ts,
        insecure_skip_verify:       session.insecure_skip_verify,
        tls_backend:                session.tls_backend,
        tls_min_version:            session.tls_min_version,
        tls_ca_file:                copy(session.tls_ca_file),
        tls_use_system_roots:       session.tls_use_system_roots,
        tls_client_cert_file:       copy(session.tls_client_cert_file),
        tls_client_key_file:        copy(session.tls_client_key_file),
        tls_enable_pq_hybrid:       session.tls_enable_pq_hybrid,
        tls_enable_session_tickets: session.tls_enable_session_tickets,
        tls_require_ocsp_stapling:  session.tls_require_ocsp_stapling,
        tls_crl_file:               copy(session.tls_crl_file),
        tls_keylog_file:            copy(session.tls_keylog_file),
        use_env_proxy:              session.use_env_proxy,
        no_proxy_rules:             session.no_proxy_rules,
        allow_loopback_ssrf:        session.allow_loopback_ssrf,
        has_invalid_tls_config:     session.has_invalid_tls_config,
        has_invalid_proxy_config:   session.has_invalid_proxy_config,
        jar:                        cookie::CanonicalCookieJar { .. },
        ..
    };
}

fn execute_doh_mock_request(
    session: const client::Session&,
    req:     const http::Request&,
) -> http::Response, bool {
    var resp = http::Response { .. };
    for &route in session.mock_routes {
        let method_ok = route.method.len == 0 || route.method[..].eq_ascii_fold(req.method[..]);
        let url_ok = route.pattern_url[..] == req.url[..] ||
            goose_core::starts_with(req.url[..], route.pattern_url[..]);
        guard method_ok && url_ok else { continue; }
        for &rip in route.resolved_ips {
            guard !is_ssrf_blocked_ip(session.ssrf_guard, rip[..]) else { return resp, false; }
        }
        resp.status_code = route.status_code;
        http::copy_headers(route.headers, resp.headers);
        for &e in resp.headers.entries {
            http::update_response_presence(resp, http::entry_name(resp.headers, e));
        }
        resp.body.append(route.body[..]);
        return resp, true;
    }
    return resp, false;
}

fn execute_doh_live_request(
    doh_client: client::Client&,
    req:        const http::Request&,
) -> http::Response, bool {
    var resp = http::Response { .. };
    let target_url, _ = url::parse(req.url[..]);
    guard target_url.valid && target_url.is_secure_scheme() else { return resp, false; }

    let host_str = target_url.hostname();
    let port_num = target_url.effective_port() as u16;
    guard !is_ssrf_blocked_ip(doh_client.ssrf_guard, host_str) &&
        !is_ssrf_blocked_port(doh_client.ssrf_guard, port_num) else {
        return resp, false;
    }

    let now_us = client::effective_clock_us(doh_client);
    let now_sec = div_euclid(now_us, 1000000);
    let now_ms = div_euclid(now_us, 1000);
    var eff_proxy_url: u8[..256] = [];
    let proxy_chain, ok_proxy = resolve_effective_hop_proxy(doh_client, host_str, true, eff_proxy_url);
    guard ok_proxy else { return resp, false; }

    var dns_candidates: net::DnsCandidate[..32] = [];
    let needs_dns = proxy_chain.is_direct ||
        (proxy_chain.servers.len > 0 && proxy_chain.servers[0].scheme == net::ProxyScheme.Socks5);
    if needs_dns {
        let dns_err = resolve_doh_bootstrap_candidates(
            doh_client, host_str, port_num, now_sec, dns_candidates,
        );
        guard http::ok(dns_err) else { return resp, false; }
    }

    let conn_t = calc_phase_timeout_ms(doh_client.connect_timeout_ms, doh_client.timeout_ms, 0);
    let tls_t = calc_phase_timeout_ms(doh_client.tls_handshake_timeout_ms, doh_client.timeout_ms, 0);
    let dial_res, dial_err = dial_live_tcp_or_proxy(
        doh_client, eff_proxy_url[..], proxy_chain, host_str, port_num,
        dns_candidates[..], conn_t, now_sec, now_ms,
    );
    guard http::ok(dial_err) else { return resp, false; }

    let https_t, _, tls_err = establish_https_transport(
        doh_client, dial_res.sock, host_str, "", tls_t, now_sec, "http/1.1", port_num,
    );
    guard http::ok(tls_err) else {
        net::fd_close(dial_res.sock);
        return resp, false;
    }

    var pconn = net::PooledConnection {
        protocol:  net::NegotiatedProtocol.Http11,
        transport: https_t,
        ..
    };
    defer pconn.transport.close();
    let eff_t: u32 = if doh_client.timeout_ms > 0 {
        min(doh_client.timeout_ms, 0xFFFFFFFF) as u32
    } else {
        5000
    };
    let ok_ex, _ = wing::execute_h1_exchange(pconn, req, target_url, resp, eff_t);
    return resp, ok_ex;
}

fn build_doh_http_request(
    session: const client::Session&,
    domain:  const u8[:],
    qtype:   u16,
    tx_id:   u16,
) -> http::Request, bool {
    var req = http::new_request(if session.doh.use_post { "POST" } else { "GET" }, "");
    http::set_header(req, "accept", rfc::DOH_CONTENT_TYPE);
    if !session.doh.use_post {
        guard dns::build_doh_get_url(session.doh.endpoint[..], domain, qtype, req.url) else {
            return req, false;
        }
        return req, true;
    }
    let clean_ep, _ = session.doh.endpoint[..].strip_suffix("{?dns}");
    guard clean_ep.starts_with_fold("https://") && clean_ep.len > 8 else { return req, false; }
    req.url.append(clean_ep);
    http::set_header(req, "content-type", rfc::DOH_CONTENT_TYPE);
    var wire_query: u8[..512] = [];
    guard dns::build_query(domain, qtype, tx_id, wire_query) else { return req, false; }
    req.body.append(wire_query[..]);
    return req, true;
}

// Dispatches a DNS-over-HTTPS wire query using an isolated HTTP client transport
// to ensure application credentials, custom headers, and interceptors do not leak to public resolvers.
// Defense(doh-response-verify): Validates NOERROR, question match, and tx_id (tx_id on POST, 0 on
// GET) and clones trust_store/insecure_skip_verify; removing allows SERVFAIL acceptance or TLS
// policy drift.
fn doh_query(
    session: const client::Session&,
    domain:  const u8[:],
    qtype:   u16,
    tx_id:   u16,
) -> dns::Response, bool {
    let req, ok_req = build_doh_http_request(session, domain, qtype, tx_id);
    guard ok_req else { return dns::Response { .. }, false; }

    var doh_client = clone_isolated_transport_client(session);
    defer client::close(doh_client);
    var res = http::Response { .. };
    var ok_http = false;
    if doh_client.mock_routes.len > 0 {
        res, ok_http = execute_doh_mock_request(doh_client, req);
    } else {
        res, ok_http = execute_doh_live_request(doh_client, req);
    }
    guard ok_http && res.status_code == rfc::STATUS_OK else { return dns::Response { .. }, false; }

    let ct_raw = res.header("content-type");
    let ct_media, _, _ = ct_raw.split_once_byte(';');
    guard ct_media.trim_lws().eq_ascii_fold(rfc::DOH_CONTENT_TYPE) else {
        return dns::Response { .. }, false;
    }

    let parsed, ok_dns = dns::parse_response(res.body[..]);
    let clean_dom = domain.trim_end_byte('.');
    let expected_tx_id: u16 = if session.doh.use_post { tx_id } else { 0 };
    guard ok_dns &&
        parsed.rcode == rfc::DNS_RCODE_NOERROR &&
        parsed.question_count == 1 &&
        parsed.qtype == qtype &&
        parsed.qclass == rfc::DNS_QCLASS_IN &&
        parsed.qname[..].eq_ascii_fold(clean_dom) &&
        parsed.tx_id == expected_tx_id else {
        return dns::Response { .. }, false;
    }
    return parsed, true;
}

fn copy_first_ech_config(recs: const dns::HttpsRecord[:], out_ech: u8[..512]&) -> bool {
    for &rec in recs {
        if rec.has_ech && rec.ech_config_list.len > 0 {
            return out_ech.try_set(rec.ech_config_list[..]);
        }
    }
    return false;
}

// Performs read-only DoH Type 65 ECH discovery without mutating `session.dns_cache`.
// Skips IP literals per RFC 9460.
fn discover_ech_config_readonly(
    session: const client::Session&,
    domain:  const u8[:],
) -> u8[..512], bool {
    var ech: u8[..512] = [];
    guard session.enable_doh && session.auto_ech_discovery else { return ech, false; }
    let _, is_ip = url::parse_ip_addr(domain);
    guard !is_ip else { return ech, false; }

    // RFC 8484 Section 4.1: DoH clients SHOULD set DNS ID to 0 for maximum HTTP cacheability.
    let dns_resp, ok_doh = doh_query(session, domain, rfc::DNS_QTYPE_HTTPS, 0);
    guard ok_doh else { return ech, false; }
    return ech, copy_first_ech_config(dns_resp.https_records[..], ech);
}

fn discover_and_cache_ech_config(
    session: client::Session&,
    domain:  const u8[:],
    now_sec: i64,
) -> u8[..512], bool {
    var ech: u8[..512] = [];
    guard session.enable_doh && session.auto_ech_discovery else { return ech, false; }

    // RFC 8484 Section 4.1: DoH clients SHOULD set DNS ID to 0 for maximum HTTP cacheability.
    let dns_resp, ok_doh = doh_query(session, domain, rfc::DNS_QTYPE_HTTPS, 0);
    guard ok_doh else { return ech, false; }

    guard dns_resp.min_ttl_sec > 0 else {
        return ech, copy_first_ech_config(dns_resp.https_records[..], ech);
    }
    var cache_entry = dns::CacheEntry {
        qtype:           rfc::DNS_QTYPE_HTTPS,
        inserted_at_sec: now_sec,
        ttl_sec:         dns_resp.min_ttl_sec,
        valid:           true,
        ..
    };
    guard cache_entry.domain.try_set(domain) else { return ech, false; }

    var found_ech = false;
    for &rec in dns_resp.https_records {
        let _ = cache_entry.https_records.try_push(rec);
        if rec.has_ech && rec.ech_config_list.len > 0 && !found_ech {
            found_ech = ech.try_set(rec.ech_config_list[..]);
        }
    }

    session.dns_cache.insert(cache_entry);
    return ech, found_ech;
}

inline fn is_localhost_dict_authority(auth: const u8[:]) -> bool {
    let no_path, _, _ = auth.partition_byte('/');
    let no_query, _, _ = no_path.partition_byte('?');
    let authority, _, _ = no_query.partition_byte('#');
    guard authority.len > 0 && !authority.contains_byte('@') && !authority.contains_byte('\\') else {
        return false;
    }
    var probe: u8[..288] = "http://";
    guard probe.try_append(authority) else { return false; }
    let parsed, p_err = url::parse(probe[..]);
    guard p_err == url::ParseError.None && parsed.valid else { return false; }
    guard parsed.username().len == 0 && parsed.password().len == 0 else { return false; }
    let host = parsed.hostname();
    return host.eq_ascii_fold("localhost") || host == "127.0.0.1" || host == "[::1]" || host == "::1";
}

inline fn is_secure_dict_origin(origin: const u8[:]) -> bool {
    guard origin.len > 0 else { return false; }
    let rest_https, is_https = origin.strip_prefix_fold("https://");
    let rest_http, is_http = origin.strip_prefix_fold("http://");
    guard is_https || is_http else { return false; }
    let after_scheme = if is_https { rest_https } else { rest_http };
    let no_path, _, _ = after_scheme.partition_byte('/');
    let no_query, _, _ = no_path.partition_byte('?');
    let authority, _, _ = no_query.partition_byte('#');
    guard authority.len > 0 && !authority.contains_byte('@') && !authority.contains_byte('\\') else {
        return false;
    }
    let parsed, p_err = url::parse(origin);
    guard p_err == url::ParseError.None && parsed.valid else { return false; }
    guard parsed.username().len == 0 && parsed.password().len == 0 else { return false; }
    let host = parsed.hostname();
    guard host.len > 0 else { return false; }
    if is_https {
        return true;
    }
    return is_localhost_dict_authority(authority);
}

inline fn is_dict_entry_usable_for_session(
    session: const client::Session&,
    entry:   const http::DictionaryEntry&,
    origin:  const u8[:],
) -> bool {
    guard entry.valid && entry.origin.len > 0 && entry.origin[..].eq_ascii_fold(origin) else {
        return false;
    }
    guard entry.ttl_sec > 0 else { return true; }
    if session.virtual_clock_us == 0 && entry.inserted_at_sec > 0 && entry.inserted_at_sec < 100000000 {
        return true;
    }
    let now_sec = div_euclid(client::effective_clock_us(session), 1000000);
    return now_sec >= entry.inserted_at_sec && goose_core::sub_sat_i64(now_sec, entry.inserted_at_sec) < entry.ttl_sec;
}

// Verifies the RFC 9842 `dcz` or `dcb` magic header and dictionary hash, then decompresses `raw_body` into `out`.
//
// Example:
//   is_dcz = true, raw_body = <valid dcz payload>, origin = "https://example.com"
//   returns: true with decompressed bytes appended to `out`
fn decode_dict_compressed_body<B>(
    session:  const client::Session&,
    origin:   const u8[:],
    is_dcz:   bool,
    raw_body: const u8[:],
    out:      B&,
) -> bool {
    var dict_hash: u8[32] = [0; 32];
    let ok_hdr = if is_dcz {
        let _, ok_z = http::decode_dcz_header(raw_body, dict_hash);
        ok_z
    } else {
        let _, ok_b = http::decode_dcb_header(raw_body, dict_hash);
        ok_b
    };
    guard ok_hdr else { return false; }
    var dict_entry = http::DictionaryEntry { .. };
    let lookup_now_sec = div_euclid(client::effective_clock_us(session), 1000000);
    guard http::dictionary_lookup_by_hash(session.dict_cache, dict_hash, dict_entry, origin, lookup_now_sec) else {
        return false;
    }
    guard is_dict_entry_usable_for_session(session, dict_entry, origin) else { return false; }
    let comp_payload, ok_magic = http::verify_dcz_dcb_magic(raw_body, is_dcz, dict_entry.sha256_hash);
    guard ok_magic else { return false; }
    if is_dcz {
        return http::decompress_dcz_payload(comp_payload, dict_entry.content[..], out);
    }
    return http::decompress_dcb_payload(comp_payload, dict_entry.content[..], out);
}

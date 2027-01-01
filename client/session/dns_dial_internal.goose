// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal DNS cache/SVCB/override/system resolution, SSRF IP sweep, proxy dialing, and pool establishment.
// ============================================================================
// DNS, SSRF & Proxy Dialer (client/session/dns_dial_internal.goose)
// ----------------------------------------------------------------------------
//   resolve_and_validate_live_host (override/SVCB/DoT/DoH/system + SSRF check)
//     -> resolve_effective_hop_proxy (env/NO_PROXY/chain)
//     -> race_ssrf_candidates_happy_eyeballs / dial_live_tcp_or_proxy
//     -> establish_pooled_connection -> register_dialed_socket_to_pool
//
// Usage:
//   let tmo = client_internal::calc_effective_timeout_ms(sess_tmo, req_tmo);
// ============================================================================
namespace wing_client_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";
import os;
import core;
import rfc.http;
import rfc.dns;
import dns.wire;
import dns.cache;
import dns.dot;
import fingerprint.types;
import fingerprint.profile;
import tls.types;
import tls.crl;
import tls.backend;
import tls.io_stream;
import http.response;
import http.altsvc;
import http.hsts;
import net.pool;
import net.proxy;
import net.socks5;
import net.http_connect;
import net.tcp;
import net.happy_eyeballs;
import net.transport;
import client.redirect;
import client.client;
import client.stream_facade_internal;
import .tls_hop_internal;

namespace client = wing_client;
namespace core = wing_core;
namespace dns = wing_dns;
namespace fingerprint = wing_fingerprint;
namespace http = wing_http;
namespace net = wing_net;
namespace rfc = wing_rfc;
namespace tls = wing_tls;

inline fn calc_effective_timeout_ms(session_timeout: i64, req_timeout: i64) -> u32 {
    let raw = if req_timeout > 0 { req_timeout } else { session_timeout };
    return min(max(raw, 1), 600000) as u32;
}

inline fn calc_phase_timeout_ms(phase_ms: i64, session_timeout: i64, req_timeout: i64) -> u32 {
    if phase_ms > 0 {
        let raw = if req_timeout > 0 { min(phase_ms, req_timeout) } else { phase_ms };
        return min(max(raw, 1), 600000) as u32;
    }
    return calc_effective_timeout_ms(session_timeout, req_timeout);
}

fn validate_resolved_ips_against_ssrf(
    ips:    const u8[:][:],
    policy: const url::SsrfPolicy&,
) -> client::RedirectError {
    guard policy.enabled else { return client::RedirectError.None; }
    guard ips.len > 0 else { return client::RedirectError.SsrfBlockedIp; }
    for ip in ips {
        guard url::is_valid_resolved_ip_literal(ip) else {
            return client::RedirectError.SsrfBlockedIp;
        }
        let blocked = if policy.deny_local_network {
            url::is_private_or_reserved_ip(ip)
        } else {
            url::is_cloud_metadata_or_reserved_ip(ip)
        };
        if blocked {
            return client::RedirectError.SsrfBlockedIp;
        }
    }
    return client::RedirectError.None;
}

inline fn is_ssrf_blocked_ip(policy: const url::SsrfPolicy&, ip: const u8[:]) -> bool {
    guard policy.enabled else { return false; }
    return if policy.deny_local_network {
        url::is_private_or_reserved_ip(ip)
    } else {
        url::is_cloud_metadata_or_reserved_ip(ip)
    };
}

fn lookup_resolve_override(
    session:         const client::Session&,
    host_str:        const u8[:],
    port_num:        u16,
    out_ip:          u8[..64]&,
    out_target_port: u16&,
) -> bool {
    out_target_port = 0;
    let clean_host = host_str.trim_lws().trim_end_byte('.');
    guard clean_host.len > 0 else { return false; }
    var wild_ip:   u8[..64] = [];
    var wild_port: u16      = 0;
    for &ov in session.resolve_overrides {
        guard ov.host[..].eq_ascii_fold(clean_host) else { continue; }
        if ov.port == port_num {
            out_target_port = ov.target_port;
            return out_ip.try_set(ov.ip[..]);
        }
        if ov.port == 0 && wild_ip.len == 0 {
            guard wild_ip.try_set(ov.ip[..]) else { return false; }
            wild_port = ov.target_port;
        }
    }
    guard wild_ip.len > 0 else { return false; }
    out_target_port = wild_port;
    return out_ip.try_set(wild_ip[..]);
}

fn try_resolve_override_candidate(
    session:        const client::Session&,
    host_str:       const u8[:],
    port_num:       u16,
    out_candidates: net::DnsCandidate[..32]&,
) -> bool, http::Error {
    var ov_ip:          u8[..64] = [];
    var ov_target_port: u16      = 0;
    guard lookup_resolve_override(session, host_str, port_num, ov_ip, ov_target_port) else {
        return false, http::Error { .. };
    }
    let eff_port = if ov_target_port > 0 { ov_target_port } else { port_num };
    if session.ssrf_guard.enabled {
        let blocked = if session.ssrf_guard.deny_local_network {
            url::is_private_or_reserved_ip(ov_ip[..])
        } else {
            url::is_cloud_metadata_or_reserved_ip(ov_ip[..])
        };
        if blocked {
            return true, http::make_error(
                rfc::STATUS_FORBIDDEN, "ssrf_guard", "SSRF: resolve override to private IP blocked",
            );
        }
        if is_ssrf_blocked_port(session.ssrf_guard, eff_port) {
            return true, http::make_error(
                rfc::STATUS_FORBIDDEN, "ssrf_guard", "SSRF: resolve override to blocked port",
            );
        }
    }
    let is_v6 = ov_ip[..].contains_byte(':');
    let fam_mismatch = (session.ip_family == net::IpFamily.Ipv4Only && is_v6) ||
        (session.ip_family == net::IpFamily.Ipv6Only && !is_v6);
    if fam_mismatch {
        return true, http::make_error(
            rfc::STATUS_BAD_GATEWAY, "transport", "IP family mismatch for resolve override",
        );
    }
    let fam = if is_v6 { net::AddressFamily.IPv6 } else { net::AddressFamily.IPv4 };
    let _ = out_candidates.try_push(net::new_dns_candidate(fam, ov_ip[..], eff_port, net::L4Protocol.Tcp, 50));
    return true, http::Error { .. };
}

fn collect_ipv4_dns_candidates(
    ssrf_guard: const url::SsrfPolicy&,
    a_entry:    const dns::CacheEntry&,
    port_num:   u16,
    out_list:   net::DnsCandidate[..8]&,
) -> bool {
    var ip4_buf: u8[..64] = [];
    for ip4 in a_entry.ipv4_hints {
        url::format_ipv4_u32(ip4, ip4_buf);
        guard !is_ssrf_blocked_ip(ssrf_guard, ip4_buf[..]) else { return false; }
        let _ = out_list.try_push(
            net::new_dns_candidate(net::AddressFamily.IPv4, ip4_buf[..], port_num, net::L4Protocol.Tcp, 40),
        );
    }
    return true;
}

fn collect_ipv6_dns_candidates(
    ssrf_guard: const url::SsrfPolicy&,
    aaaa_entry: const dns::CacheEntry&,
    port_num:   u16,
    out_list:   net::DnsCandidate[..8]&,
) -> bool {
    var ip6_buf: u8[..64] = [];
    for &ip6 in aaaa_entry.ipv6_hints {
        url::format_ipv6_bytes(ip6, ip6_buf);
        guard !is_ssrf_blocked_ip(ssrf_guard, ip6_buf[..]) else { return false; }
        let _ = out_list.try_push(
            net::new_dns_candidate(net::AddressFamily.IPv6, ip6_buf[..], port_num, net::L4Protocol.Tcp, 50),
        );
    }
    return true;
}

inline fn is_ssrf_blocked_port(policy: const url::SsrfPolicy&, port: u16) -> bool {
    guard policy.enabled else { return false; }
    let port_val = port as i32;
    if policy.denied_ports.contains(port_val) { return true; }
    if policy.allowed_ports.len > 0 {
        return !policy.allowed_ports.contains(port_val);
    }
    return policy.deny_local_network && url::is_dangerous_service_port(port_val);
}

fn append_svcb_hint_candidate(
    ssrf_guard: const url::SsrfPolicy&,
    ip_str:     const u8[:],
    fam:        net::AddressFamily,
    eff_port:   u16,
    priority:   u8,
    out_list:   net::DnsCandidate[..8]&,
) -> bool {
    guard !is_ssrf_blocked_port(ssrf_guard, eff_port) && !is_ssrf_blocked_ip(ssrf_guard, ip_str) else {
        return false;
    }
    let _ = out_list.try_push(net::new_dns_candidate(fam, ip_str, eff_port, net::L4Protocol.Tcp, priority));
    return true;
}

fn collect_https_svcb_hint_candidates(
    ssrf_guard: const url::SsrfPolicy&,
    meta:       const net::ConnectionEndpointMetadata&,
    eff_port:   u16,
    task:       net::DnsRaceTask&,
) -> bool {
    if task.ipv6_candidates.len == 0 {
        for &ip6_str in meta.ipv6_hints {
            guard append_svcb_hint_candidate(
                ssrf_guard, ip6_str[..], net::AddressFamily.IPv6, eff_port, 50, task.ipv6_candidates,
            ) else { return false; }
        }
    }
    if task.ipv4_candidates.len == 0 {
        for &ip4_str in meta.ipv4_hints {
            guard append_svcb_hint_candidate(
                ssrf_guard, ip4_str[..], net::AddressFamily.IPv4, eff_port, 40, task.ipv4_candidates,
            ) else { return false; }
        }
    }
    return true;
}

fn resolve_https_svcb_record<B>(
    session:      client::Session&,
    host_str:     const u8[:],
    port_num:     u16,
    now_sec:      i64,
    task:         net::DnsRaceTask&,
    out_ech_list: B&,
) -> bool {
    let https_entry, h_stat = session.dns_cache.lookup_mut(host_str, rfc::DNS_QTYPE_HTTPS, now_sec);
    guard https_entry && h_stat == dns::CacheStatus.Fresh && https_entry.https_records.len > 0 else {
        return true;
    }
    var got_svcb = false;
    for &rec in https_entry.https_records {
        let meta, eff_port = net::extract_https_svcb_metadata(rec, port_num, host_str);
        guard !is_ssrf_blocked_port(session.ssrf_guard, eff_port) else { return false; }
        if !got_svcb {
            task.metadata = meta;
            task.https_status = net::DnsQueryStatus.Success;
            got_svcb = true;
        }
        if (session.enable_ech || session.auto_ech_discovery) && rec.has_ech && out_ech_list.len == 0 {
            guard rec.ech_config_list.len > 0 else { return false; }
            guard out_ech_list.try_set(rec.ech_config_list[..]) else { return false; }
        }
        guard collect_https_svcb_hint_candidates(session.ssrf_guard, meta, eff_port, task) else {
            return false;
        }
    }
    return true;
}

fn lookup_dns_https_h3_endpoint(
    dns_cache:    dns::Cache&,
    host_str:     const u8[:],
    default_port: u16,
    now_sec:      i64,
) -> http::AltSvcEndpoint, bool {
    var ep = http::AltSvcEndpoint { .. };
    let https_entry, h_stat = dns_cache.lookup_mut(host_str, rfc::DNS_QTYPE_HTTPS, now_sec);
    guard https_entry && h_stat != dns::CacheStatus.Expired && https_entry.https_records.len > 0 else {
        return ep, false;
    }
    let meta, eff_port = net::extract_https_svcb_metadata(https_entry.https_records[0], default_port);
    guard meta.alpn_h3 else { return ep, false; }
    ep.port = eff_port;
    ep.max_age_sec = 86400;
    ep.persist = false;
    let _ = ep.proto.try_set("h3");
    let target_h = if meta.target_name.len > 0 { meta.target_name[..] } else { host_str };
    let _ = ep.host.try_append(target_h);
    return ep, true;
}

fn append_resolved_ip_hint(
    ip:         const u8[:],
    a_entry:    dns::CacheEntry&,
    aaaa_entry: dns::CacheEntry&,
) {
    if ip.contains_byte(':') {
        let oct6, ok6 = url::parse_ipv6_octets(ip);
        if ok6 { let _ = aaaa_entry.ipv6_hints.try_push(oct6); }
        return;
    }
    let ip4, ok4 = url::parse_ipv4_u32(ip);
    if ok4 { let _ = a_entry.ipv4_hints.try_push(ip4); }
}

fn cache_resolved_system_dns(
    dns_cache:    dns::Cache&,
    host_str:     const u8[:],
    resolved_ips: const u8[..64][:],
    now_sec:      i64,
) {
    guard host_str.len > 0 && host_str.len <= 255 else { return; }
    let _, is_ip_lit = url::parse_ip_addr(host_str);
    guard !is_ip_lit else { return; }

    var a_entry = dns::CacheEntry {
        qtype:           rfc::DNS_QTYPE_A,
        inserted_at_sec: now_sec,
        ttl_sec:         60,
        stale_ttl_sec:   0,
        valid:           true,
        ..
    };
    var aaaa_entry = dns::CacheEntry {
        qtype:           rfc::DNS_QTYPE_AAAA,
        inserted_at_sec: now_sec,
        ttl_sec:         60,
        stale_ttl_sec:   0,
        valid:           true,
        ..
    };
    guard a_entry.domain.try_set(host_str) && aaaa_entry.domain.try_set(host_str) else { return; }
    for &ip in resolved_ips {
        append_resolved_ip_hint(ip[..], a_entry, aaaa_entry);
    }
    if a_entry.ipv4_hints.len > 0 {
        dns_cache.insert(a_entry);
    }
    if aaaa_entry.ipv6_hints.len > 0 {
        dns_cache.insert(aaaa_entry);
    }
}

fn build_dot_tls_config(
    session:  const client::Session&,
    host_str: const u8[:],
    port_num: u16,
    out_cfg:  tls::TlsBackendConfig&,
) -> bool {
    guard !session.has_invalid_tls_config else { return false; }
    let sni_src = if session.dot.sni.len > 0 { session.dot.sni[..] } else { host_str };
    let now_sec = div_euclid(client::effective_clock_us(session), 1000000);
    let is_hsts = session.enable_hsts &&
        (session.hsts.is_hsts_host(sni_src, now_sec) || session.hsts.is_hsts_host(host_str, now_sec));
    let eff_insecure = session.insecure_skip_verify && !is_hsts;
    out_cfg = tls::TlsBackendConfig {
        kind:                   session.tls_backend,
        min_version:            session.tls_min_version,
        port:                   port_num,
        is_server:              false,
        insecure_skip_verify:   eff_insecure,
        use_system_roots:       session.tls_use_system_roots,
        trust_store:            session.trust_store,
        enable_pq_hybrid:       session.tls_enable_pq_hybrid,
        enable_session_tickets: session.tls_enable_session_tickets,
        require_ocsp_stapling:  session.tls_require_ocsp_stapling,
        ..
    };
    guard out_cfg.server_name.try_set(sni_src) &&
        out_cfg.alpn_wire.try_push(rfc::DOT_ALPN.len as u8) &&
        out_cfg.alpn_wire.try_append(rfc::DOT_ALPN) else {
        return false;
    }
    if session.tls_ca_file.len > 0 {
        guard out_cfg.ca_file.try_set(session.tls_ca_file[..]) else { return false; }
    }
    if session.tls_crl_file.len > 0 {
        let crl_h, ok_crl = load_crl_handle_from_file(session.tls_crl_file[..]);
        guard ok_crl else { return false; }
        out_cfg.crl = crl_h;
    }
    if session.tls_keylog_file.len > 0 {
        guard out_cfg.keylog_file.try_set(session.tls_keylog_file[..]) else {
            tls::crl_release(out_cfg.crl);
            out_cfg.crl = tls::CrlHandle { .. };
            return false;
        }
    }
    return true;
}

// Executes an RFC 7858 DNS-over-TLS query over TCP + `tls::TlsIoStream<net::Transport.Tcp>`.
fn execute_dot_live_query(
    session: const client::Session&,
    domain:  const u8[:],
    qtype:   u16,
    tx_id:   u16,
) -> dns::Response, bool {
    let host_str = session.dot.host[..];
    let port_num = if session.dot.port > 0 { session.dot.port } else { rfc::DOT_DEFAULT_PORT };
    guard host_str.len > 0 else { return dns::Response { .. }, false; }
    guard !is_ssrf_blocked_ip(session.ssrf_guard, host_str) &&
        !is_ssrf_blocked_port(session.ssrf_guard, port_num) else {
        return dns::Response { .. }, false;
    }

    var tls_cfg = tls::TlsBackendConfig { .. };
    defer tls::crl_release(tls_cfg.crl);
    guard build_dot_tls_config(session, host_str, port_num, tls_cfg) else {
        return dns::Response { .. }, false;
    }

    let timeout_ms: u32 = if session.dot.timeout_ms > 0 {
        session.dot.timeout_ms
    } else {
        calc_effective_timeout_ms(session.timeout_ms, 0)
    };
    let start_ns = core::sim_now_ns();
    let deadline_ns = goose_core::add_sat_i64(start_ns, goose_core::mul_sat_i64(timeout_ms, 1000000));
    let sock = net::tcp_connect(host_str, port_num, timeout_ms);
    guard sock > 0 else { return dns::Response { .. }, false; }

    let tcp_io = net::Transport.Tcp { fd: sock };
    var tls_stream, open_st = tls::tls_io_open(tcp_io, tls_cfg);
    guard open_st == tls::TlsBackendStatus.Ok else {
        net::close(tcp_io);
        return dns::Response { .. }, false;
    }
    defer tls::close(tls_stream);

    let rem_hs_ms = div_euclid(goose_core::sub_sat_i64(deadline_ns, core::sim_now_ns()), 1000000);
    guard rem_hs_ms > 0 else { return dns::Response { .. }, false; }
    let eff_hs_ms = min(rem_hs_ms, timeout_ms) as u32;
    guard tls::tls_io_handshake(tls_stream, eff_hs_ms) == tls::TlsBackendStatus.Ok else {
        return dns::Response { .. }, false;
    }

    let rem_ex_ms = div_euclid(goose_core::sub_sat_i64(deadline_ns, core::sim_now_ns()), 1000000);
    guard rem_ex_ms > 0 else { return dns::Response { .. }, false; }
    let eff_ex_ms = min(rem_ex_ms, timeout_ms) as u32;
    var resp = dns::Response { .. };
    guard dns::dot_exchange_stream(tls_stream, domain, qtype, tx_id, resp, eff_ex_ms) else {
        return dns::Response { .. }, false;
    }
    let clean_dom = domain.trim_end_byte('.');
    guard resp.rcode == rfc::DNS_RCODE_NOERROR &&
        resp.question_count == 1 &&
        resp.qtype == qtype &&
        resp.qclass == rfc::DNS_QCLASS_IN &&
        resp.qname[..].eq_ascii_fold(clean_dom) else {
        return dns::Response { .. }, false;
    }
    return resp, true;
}

fn try_resolve_dot_ips(
    session:      const client::Session&,
    host_str:     const u8[:],
    resolved_ips: u8[..64][..16]&,
) -> bool {
    guard session.enable_dot else { return false; }
    let _, is_ip = url::parse_ip_addr(host_str);
    guard !is_ip else { return false; }

    var ip_buf: u8[..64] = [];
    if session.ip_family != net::IpFamily.Ipv4Only {
        let r6, ok6 = execute_dot_live_query(session, host_str, rfc::DNS_QTYPE_AAAA, 0xD076);
        if ok6 {
            for &ip6 in r6.aaaa_records {
                ip_buf.clear();
                url::format_ipv6_bytes(ip6, ip_buf);
                let _ = resolved_ips.try_push(ip_buf);
            }
        }
    }
    if session.ip_family != net::IpFamily.Ipv6Only {
        let r4, ok4 = execute_dot_live_query(session, host_str, rfc::DNS_QTYPE_A, 0xD074);
        if ok4 {
            for ip4 in r4.a_records {
                ip_buf.clear();
                url::format_ipv4_u32(ip4, ip_buf);
                let _ = resolved_ips.try_push(ip_buf);
            }
        }
    }
    return resolved_ips.len > 0;
}

fn try_resolve_doh_ips(
    session:      const client::Session&,
    host_str:     const u8[:],
    resolved_ips: u8[..64][..16]&,
) -> bool {
    guard session.enable_doh else { return false; }
    let _, is_ip = url::parse_ip_addr(host_str);
    guard !is_ip else { return false; }

    var ip_buf: u8[..64] = [];
    if session.ip_family != net::IpFamily.Ipv4Only {
        let r6, ok6 = doh_query(session, host_str, rfc::DNS_QTYPE_AAAA, 0xD046);
        if ok6 {
            for &ip6 in r6.aaaa_records {
                ip_buf.clear();
                url::format_ipv6_bytes(ip6, ip_buf);
                let _ = resolved_ips.try_push(ip_buf);
            }
        }
    }
    if session.ip_family != net::IpFamily.Ipv6Only {
        let r4, ok4 = doh_query(session, host_str, rfc::DNS_QTYPE_A, 0xD044);
        if ok4 {
            for ip4 in r4.a_records {
                ip_buf.clear();
                url::format_ipv4_u32(ip4, ip_buf);
                let _ = resolved_ips.try_push(ip_buf);
            }
        }
    }
    return resolved_ips.len > 0;
}

fn finalize_dns_candidates_from_ips(
    session:        client::Session&,
    host_str:       const u8[:],
    port_num:       u16,
    now_sec:        i64,
    resolved_ips:   const u8[..64][:],
    task:           net::DnsRaceTask&,
    out_candidates: net::DnsCandidate[..32]&,
) -> http::Error {
    for &ip in resolved_ips {
        guard !is_ssrf_blocked_ip(session.ssrf_guard, ip[..]) else {
            return http::make_error(
                rfc::STATUS_FORBIDDEN, "ssrf_guard", "SSRF: DNS rebinding to private IP blocked",
            );
        }
        if ip[..].contains_byte(':') {
            let _ = task.ipv6_candidates.try_push(
                net::new_dns_candidate(net::AddressFamily.IPv6, ip[..], port_num, net::L4Protocol.Tcp, 50),
            );
        } else {
            let _ = task.ipv4_candidates.try_push(
                net::new_dns_candidate(net::AddressFamily.IPv4, ip[..], port_num, net::L4Protocol.Tcp, 40),
            );
        }
    }
    let pref_fam, _ = net::lookup_preferred_family(session.af_cache, host_str, now_sec);
    net::interleave_candidates_by_preference(
        task.ipv6_candidates[..], task.ipv4_candidates[..], pref_fam, out_candidates,
    );
    guard out_candidates.len > 0 else {
        return http::make_error(rfc::STATUS_BAD_GATEWAY, "transport", "DNS resolution returned no usable IP");
    }
    cache_resolved_system_dns(session.dns_cache, host_str, resolved_ips, now_sec);
    return http::Error { .. };
}

fn resolve_direct_dns_candidates(
    session:        client::Session&,
    host_str:       const u8[:],
    port_num:       u16,
    now_sec:        i64,
    task:           net::DnsRaceTask&,
    out_candidates: net::DnsCandidate[..32]&,
) -> http::Error {
    var resolved_ips: u8[..64][..16] = [];
    let _, is_ip_lit = url::parse_ip_addr(host_str);
    if session.enable_dot && !is_ip_lit {
        guard try_resolve_dot_ips(session, host_str, resolved_ips) else {
            return http::make_error(rfc::STATUS_BAD_GATEWAY, "dns", "DoT DNS resolution failed (fail-closed)");
        }
    } else if session.enable_doh && !is_ip_lit {
        guard try_resolve_doh_ips(session, host_str, resolved_ips) else {
            return http::make_error(rfc::STATUS_BAD_GATEWAY, "dns", "DoH DNS resolution failed (fail-closed)");
        }
    } else {
        guard net::resolve_host_ips(host_str, resolved_ips, session.ip_family) else {
            return http::make_error(rfc::STATUS_BAD_GATEWAY, "transport", "DNS resolution failed");
        }
    }
    return finalize_dns_candidates_from_ips(
        session, host_str, port_num, now_sec, resolved_ips[..], task, out_candidates,
    );
}

fn resolve_system_dns_candidates(
    session:        client::Session&,
    host_str:       const u8[:],
    port_num:       u16,
    now_sec:        i64,
    task:           net::DnsRaceTask&,
    out_candidates: net::DnsCandidate[..32]&,
) -> http::Error {
    var resolved_ips: u8[..64][..16] = [];
    let _, is_ip_lit = url::parse_ip_addr(host_str);
    if session.enable_dot && !is_ip_lit {
        guard try_resolve_dot_ips(session, host_str, resolved_ips) else {
            return http::make_error(rfc::STATUS_BAD_GATEWAY, "dns", "DoT DNS resolution failed (fail-closed)");
        }
    } else if session.enable_doh && !is_ip_lit {
        guard try_resolve_doh_ips(session, host_str, resolved_ips) else {
            return http::make_error(rfc::STATUS_BAD_GATEWAY, "dns", "DoH DNS resolution failed (fail-closed)");
        }
    } else {
        guard net::resolve_host_ips(host_str, resolved_ips, session.ip_family) else {
            return http::make_error(rfc::STATUS_BAD_GATEWAY, "transport", "DNS resolution failed");
        }
    }
    return finalize_dns_candidates_from_ips(
        session, host_str, port_num, now_sec, resolved_ips[..], task, out_candidates,
    );
}

fn collect_cached_address_candidates(
    session:  client::Session&,
    host_str: const u8[:],
    port_num: u16,
    now_sec:  i64,
    task:     net::DnsRaceTask&,
) -> bool {
    if session.ip_family != net::IpFamily.Ipv6Only {
        let a_entry, a_stat = session.dns_cache.lookup_mut(host_str, rfc::DNS_QTYPE_A, now_sec);
        if a_entry && a_stat != dns::CacheStatus.Expired {
            guard collect_ipv4_dns_candidates(session.ssrf_guard, a_entry, port_num, task.ipv4_candidates) else {
                return false;
            }
            task.a_status = net::DnsQueryStatus.Success;
        }
    }
    if session.ip_family != net::IpFamily.Ipv4Only {
        let aaaa_entry, aaaa_stat = session.dns_cache.lookup_mut(host_str, rfc::DNS_QTYPE_AAAA, now_sec);
        if aaaa_entry && aaaa_stat != dns::CacheStatus.Expired {
            guard collect_ipv6_dns_candidates(session.ssrf_guard, aaaa_entry, port_num, task.ipv6_candidates) else {
                return false;
            }
            task.aaaa_status = net::DnsQueryStatus.Success;
        }
    }
    return true;
}

fn has_fresh_https_ech_flag(session: client::Session&, host_str: const u8[:], now_sec: i64) -> bool {
    let https_entry, h_stat = session.dns_cache.lookup_mut(host_str, rfc::DNS_QTYPE_HTTPS, now_sec);
    guard https_entry && h_stat == dns::CacheStatus.Fresh else { return false; }
    for &rec in https_entry.https_records {
        if rec.has_ech { return true; }
    }
    return false;
}

fn ensure_ech_config_if_required<B>(
    session:      client::Session&,
    host_str:     const u8[:],
    now_sec:      i64,
    out_ech_list: B&,
) -> http::Error {
    let svcb_mandates_ech = if session.auto_ech_discovery && out_ech_list.len == 0 {
        has_fresh_https_ech_flag(session, host_str, now_sec)
    } else {
        false
    };
    let need_ech = session.enable_ech || (session.auto_ech_discovery && svcb_mandates_ech);
    guard need_ech && out_ech_list.len == 0 else { return http::Error { .. }; }
    let disc_ech, ok_disc = client::resolve_ech_config(session, host_str, now_sec);
    if ok_disc && disc_ech.len > 0 {
        guard out_ech_list.try_set(disc_ech[..]) else {
            return http::make_error(
                rfc::STATUS_BAD_GATEWAY, "tls", "ECHConfigList exceeds buffer capacity",
            );
        }
    }
    guard out_ech_list.len > 0 else {
        return http::make_error(
            rfc::STATUS_BAD_GATEWAY, "tls", "ECH required but no ECHConfigList available",
        );
    }
    return http::Error { .. };
}

fn resolve_bootstrap_dns_candidates(
    session:        client::Session&,
    host_str:       const u8[:],
    port_num:       u16,
    now_sec:        i64,
    task:           net::DnsRaceTask&,
    out_candidates: net::DnsCandidate[..32]&,
) -> http::Error {
    var resolved_ips: u8[..64][..16] = [];
    let _, is_ip_lit = url::parse_ip_addr(host_str);
    if session.enable_dot && !is_ip_lit {
        guard try_resolve_dot_ips(session, host_str, resolved_ips) else {
            return http::make_error(rfc::STATUS_BAD_GATEWAY, "dns", "DoT DNS resolution failed (fail-closed)");
        }
    } else {
        guard net::resolve_host_ips(host_str, resolved_ips, session.ip_family) else {
            return http::make_error(rfc::STATUS_BAD_GATEWAY, "transport", "DNS resolution failed");
        }
    }
    return finalize_dns_candidates_from_ips(
        session, host_str, port_num, now_sec, resolved_ips[..], task, out_candidates,
    );
}

fn prepare_live_host_candidates_no_ech(
    session:        client::Session&,
    host_str:       const u8[:],
    port_num:       u16,
    now_sec:        i64,
    task:           net::DnsRaceTask&,
    out_candidates: net::DnsCandidate[..32]&,
) -> bool, http::Error {
    out_candidates.clear();
    let has_override, ov_err = try_resolve_override_candidate(session, host_str, port_num, out_candidates);
    if has_override {
        return true, ov_err;
    }

    let now_ms = goose_core::mul_sat_i64(now_sec, 1000);
    guard collect_cached_address_candidates(session, host_str, port_num, now_sec, task) else {
        return true, http::make_error(rfc::STATUS_FORBIDDEN, "ssrf_guard", "SSRF: DNS rebinding to private IP blocked");
    }
    if session.ip_family == net::IpFamily.Ipv6Only { task.ipv4_candidates.clear(); }
    if session.ip_family == net::IpFamily.Ipv4Only { task.ipv6_candidates.clear(); }

    let _ = task.check_dns_resolution_delay_tick(goose_core::add_sat_i64(now_ms, rfc::HE_RESOLUTION_DELAY_MS));
    let pref_fam, _ = net::lookup_preferred_family(session.af_cache, host_str, now_sec);
    net::interleave_candidates_by_preference(
        task.ipv6_candidates[..], task.ipv4_candidates[..], pref_fam, out_candidates,
    );
    return out_candidates.len > 0, http::Error { .. };
}

fn resolve_doh_bootstrap_candidates(
    session:        client::Session&,
    host_str:       const u8[:],
    port_num:       u16,
    now_sec:        i64,
    out_candidates: net::DnsCandidate[..32]&,
) -> http::Error {
    var task = net::new_dns_race_task(port_num);
    let done, err = prepare_live_host_candidates_no_ech(
        session, host_str, port_num, now_sec, task, out_candidates,
    );
    if done { return err; }
    return resolve_bootstrap_dns_candidates(
        session, host_str, port_num, now_sec, task, out_candidates,
    );
}

fn resolve_live_host_candidates_no_ech(
    session:        client::Session&,
    host_str:       const u8[:],
    port_num:       u16,
    now_sec:        i64,
    out_candidates: net::DnsCandidate[..32]&,
) -> http::Error {
    var task = net::new_dns_race_task(port_num);
    let done, err = prepare_live_host_candidates_no_ech(
        session, host_str, port_num, now_sec, task, out_candidates,
    );
    if done { return err; }
    return resolve_direct_dns_candidates(
        session, host_str, port_num, now_sec, task, out_candidates,
    );
}

// Extracts ECHConfigList from a fresh cached HTTPS SVCB record into `out_ech_list`.
//
// Example:
//   host_str = "ech.example", now_sec = 1000
//   returns: true (out_ech_list populated when fresh HTTPS record carries ECH)
fn extract_cached_ech_config<B>(
    session:      client::Session&,
    host_str:     const u8[:],
    now_sec:      i64,
    out_ech_list: B&,
) -> bool {
    guard session.enable_ech || session.auto_ech_discovery else { return true; }
    let https_entry, h_stat = session.dns_cache.lookup_mut(host_str, rfc::DNS_QTYPE_HTTPS, now_sec);
    guard https_entry && h_stat == dns::CacheStatus.Fresh && https_entry.https_records.len > 0 else {
        return true;
    }
    for &rec in https_entry.https_records {
        guard rec.has_ech && out_ech_list.len == 0 else { continue; }
        guard rec.ech_config_list.len > 0 && out_ech_list.try_set(rec.ech_config_list[..]) else {
            out_ech_list.clear();
            return false;
        }
    }
    return true;
}

// Resolves ECHConfigList from HTTPS SVCB cache or ECH discovery without performing address DNS.
fn resolve_live_host_ech_only<B>(
    session:      client::Session&,
    host_str:     const u8[:],
    now_sec:      i64,
    out_ech_list: B&,
    require_ech:  bool = true,
) -> http::Error {
    out_ech_list.clear();
    guard extract_cached_ech_config(session, host_str, now_sec, out_ech_list) else {
        return http::make_error(
            rfc::STATUS_FORBIDDEN, "ssrf_guard", "SSRF: HTTPS SVCB hint or ECH rejected",
        );
    }
    if require_ech {
        let ech_err = ensure_ech_config_if_required(session, host_str, now_sec, out_ech_list);
        guard http::ok(ech_err) else {
            out_ech_list.clear();
            return ech_err;
        }
    }
    return http::Error { .. };
}

fn resolve_and_validate_live_host<B>(
    session:        client::Session&,
    host_str:       const u8[:],
    port_num:       u16,
    now_sec:        i64,
    out_candidates: net::DnsCandidate[..32]&,
    out_ech_list:   B&,
    require_ech:    bool = true,
) -> http::Error {
    var committed = false;
    defer if !committed { out_candidates.clear(); out_ech_list.clear(); };
    out_candidates.clear();
    out_ech_list.clear();

    let has_override, ov_err = try_resolve_override_candidate(session, host_str, port_num, out_candidates);
    if has_override {
        guard http::ok(ov_err) else { return ov_err; }
        let ech_err = resolve_live_host_ech_only(session, host_str, now_sec, out_ech_list, require_ech);
        guard http::ok(ech_err) else { return ech_err; }
        committed = true;
        return http::Error { .. };
    }

    let now_ms = goose_core::mul_sat_i64(now_sec, 1000);
    var task = net::new_dns_race_task(port_num);

    guard collect_cached_address_candidates(session, host_str, port_num, now_sec, task) else {
        return http::make_error(rfc::STATUS_FORBIDDEN, "ssrf_guard", "SSRF: DNS rebinding to private IP blocked");
    }
    guard resolve_https_svcb_record(
        session, host_str, port_num, now_sec, task, out_ech_list,
    ) else {
        return http::make_error(rfc::STATUS_FORBIDDEN, "ssrf_guard", "SSRF: HTTPS SVCB hint or ECH rejected");
    }
    if require_ech {
        let ech_err = ensure_ech_config_if_required(session, host_str, now_sec, out_ech_list);
        guard http::ok(ech_err) else { return ech_err; }
    }
    if session.ip_family == net::IpFamily.Ipv6Only { task.ipv4_candidates.clear(); }
    if session.ip_family == net::IpFamily.Ipv4Only { task.ipv6_candidates.clear(); }

    let _ = task.check_dns_resolution_delay_tick(goose_core::add_sat_i64(now_ms, rfc::HE_RESOLUTION_DELAY_MS));
    let pref_fam, _ = net::lookup_preferred_family(session.af_cache, host_str, now_sec);
    net::interleave_candidates_by_preference(
        task.ipv6_candidates[..], task.ipv4_candidates[..], pref_fam, out_candidates,
    );
    if out_candidates.len == 0 {
        let sys_err = resolve_system_dns_candidates(
            session, host_str, port_num, now_sec, task, out_candidates,
        );
        guard http::ok(sys_err) else { return sys_err; }
    }
    committed = true;
    return http::Error { .. };
}

// Strips ASCII whitespace, IPv6 brackets, optional `:port`, and trailing `.` from a host token.
//
// Example:
//   raw = "[::1]:8443" -> "::1"
//   raw = "Api.Example.COM.:443" -> "Api.Example.COM"
fn normalize_no_proxy_host(raw: const u8[:]) -> const u8[:] {
    var s = raw.trim_ascii_space();
    guard s.len > 0 else { return ""; }
    if s[0] == '[' {
        let rb = s.index_of_byte(']');
        if rb > 1 && rb <= s.len {
            s = s[1..rb];
        }
    } else {
        let c1 = s.index_of_byte(':');
        if c1 > 0 && c1 < s.len && c1 == s.last_index_of_byte(':') {
            s = s[..c1];
        }
    }
    return s.trim_end_byte('.');
}

fn match_no_proxy_domain_suffix(pat: const u8[:], norm_host: const u8[:]) -> bool {
    let dot_sfx = if pat.len >= 2 && goose_core::starts_with(pat, "*.") { pat[1..] } else { pat };
    let clean_sfx = dot_sfx.trim_end_byte('.');
    guard clean_sfx.len > 1 else { return false; }
    return norm_host.ends_with_fold(clean_sfx) || norm_host.eq_ascii_fold(clean_sfx[1..]);
}

fn match_no_proxy_pattern(pattern: const u8[:], norm_host: const u8[:]) -> bool {
    let pat = pattern.trim_ascii_space();
    guard pat.len > 0 && norm_host.len > 0 else { return false; }
    if pat == "*" { return true; }
    if pat.eq_ascii_fold("localhost") { return url::is_localhost_name(norm_host); }
    if pat.contains_byte('/') {
        let cidr, ok_cidr = url::parse_cidr(pat);
        let hip, ok_hip = url::parse_ip_addr(norm_host);
        return ok_cidr && ok_hip && url::cidr_contains_ip(cidr, hip);
    }
    if goose_core::starts_with(pat, ".") || goose_core::starts_with(pat, "*.") {
        return match_no_proxy_domain_suffix(pat, norm_host);
    }
    let norm_pat = normalize_no_proxy_host(pat);
    guard norm_pat.len > 0 else { return false; }
    let pip, ok_pip = url::parse_ip_addr(norm_pat);
    if ok_pip {
        let hip, ok_hip = url::parse_ip_addr(norm_host);
        return ok_hip && url::ip_addr_equals(pip, hip);
    }
    return norm_host.eq_ascii_fold(norm_pat);
}

fn matches_env_no_proxy(norm_host: const u8[:]) -> bool {
    var raw: u8[>..] = [];
    if !env("NO_PROXY", raw) || raw.len == 0 {
        raw.clear();
        guard env("no_proxy", raw) && raw.len > 0 else { return false; }
    }
    var tokenizer = goose_core::make_byte_tokenizer(raw[..], ',');
    loop {
        let tok, has_tok = goose_core::token_next(tokenizer);
        guard has_tok else { break; }
        if match_no_proxy_pattern(tok, norm_host) {
            return true;
        }
    }
    return false;
}

// Returns `(found_non_empty, fits_in_out)`. Oversized env proxy values return `(true, false)` to fail closed.
fn read_first_non_empty_env(names: const u8[:][:], out: u8[..256]&) -> bool, bool {
    var raw: u8[>..] = [];
    for name in names {
        raw.clear();
        guard env(name, raw) else { continue; }
        let trimmed = raw[..].trim_ascii_space();
        guard trimmed.len > 0 else { continue; }
        return true, out.try_set(trimmed);
    }
    return false, true;
}

fn resolve_env_proxy_url(is_https: bool, out_url: u8[..256]&) -> bool, bool {
    let https_vars: const u8[:][4] = ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"];
    let http_vars:  const u8[:][4] = ["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"];
    if is_https {
        return read_first_non_empty_env(https_vars[..], out_url);
    }
    return read_first_non_empty_env(http_vars[..], out_url);
}

fn hash_proxy_url_creds(p_url: const url::Url&) -> u64 {
    let user = p_url.username();
    let pass = p_url.password();
    guard user.len > 0 || pass.len > 0 else { return 0; }
    var h = core::wyhash64(user, 0x517cc1b727220a95);
    h = core::hash_combine_u64(h, core::wyhash64(pass, 0x9e3779b97f4a7c15));
    return if h == 0 { 1 } else { h };
}

fn build_proxy_chain_from_url(proxy_url: const u8[:]) -> net::ProxyChain, bool {
    guard proxy_url.len > 0 else { return net::new_direct_proxy_chain(), true; }
    let p_url, _ = url::parse(proxy_url);
    guard p_url.valid && p_url.hostname().len > 0 else { return net::new_direct_proxy_chain(), false; }
    let sc = p_url.scheme();
    var p_scheme = net::ProxyScheme.Http;
    if sc == "https" {
        p_scheme = net::ProxyScheme.Https;
    } else if sc == "socks5h" {
        p_scheme = net::ProxyScheme.Socks5h;
    } else if sc == "socks5" {
        p_scheme = net::ProxyScheme.Socks5;
    } else if sc != "http" {
        return net::new_direct_proxy_chain(), false;
    }
    let raw_port = p_url.effective_port();
    let p_port: u16 = if raw_port > 0 {
        raw_port as u16
    } else if p_scheme == net::ProxyScheme.Socks5 || p_scheme == net::ProxyScheme.Socks5h {
        1080
    } else if p_scheme == net::ProxyScheme.Https {
        443
    } else {
        80
    };
    let ps = net::new_proxy_server(p_scheme, p_url.hostname(), p_port, hash_proxy_url_creds(p_url));
    guard !ps.overflowed else { return net::new_direct_proxy_chain(), false; }
    return net::new_single_proxy_chain(ps), true;
}

fn resolve_hop_proxy_chain(session: const client::Session&) -> net::ProxyChain, bool {
    if session.proxy_url.len == 0 {
        return net::new_direct_proxy_chain(), true;
    }
    let p_url, _ = url::parse(session.proxy_url[..]);
    guard p_url.valid && p_url.hostname().len > 0 else {
        return net::new_direct_proxy_chain(), false;
    }
    let sc = p_url.scheme();
    var p_scheme = net::ProxyScheme.Http;
    if sc == "https" {
        p_scheme = net::ProxyScheme.Https;
    } else if sc == "socks5h" {
        p_scheme = net::ProxyScheme.Socks5h;
    } else if sc == "socks5" {
        p_scheme = net::ProxyScheme.Socks5;
    } else if sc != "http" {
        return net::new_direct_proxy_chain(), false;
    }
    let raw_port = p_url.effective_port();
    let p_port: u16 = if raw_port > 0 {
        raw_port as u16
    } else if p_scheme == net::ProxyScheme.Socks5 || p_scheme == net::ProxyScheme.Socks5h {
        1080
    } else if p_scheme == net::ProxyScheme.Https {
        443
    } else {
        80
    };
    let ps = net::new_proxy_server(p_scheme, p_url.hostname(), p_port, hash_proxy_url_creds(p_url));
    guard !ps.overflowed else { return net::new_direct_proxy_chain(), false; }
    return net::new_single_proxy_chain(ps), true;
}

fn resolve_effective_hop_proxy(
    session:       const client::Session&,
    host_str:      const u8[:],
    is_https:      bool,
    out_proxy_url: u8[..256]&,
) -> net::ProxyChain, bool {
    out_proxy_url.clear();
    guard !session.has_invalid_proxy_config else {
        return net::new_direct_proxy_chain(), false;
    }
    if client::is_no_proxy_host(session, host_str) {
        return net::new_direct_proxy_chain(), true;
    }
    if session.proxy_url.len > 0 {
        let _ = out_proxy_url.try_set(session.proxy_url[..]);
        return resolve_hop_proxy_chain(session);
    }
    if session.use_env_proxy {
        let found_env, ok_env = resolve_env_proxy_url(is_https, out_proxy_url);
        guard ok_env else { return net::new_direct_proxy_chain(), false; }
        if found_env {
            return build_proxy_chain_from_url(out_proxy_url[..]);
        }
    }
    return net::new_direct_proxy_chain(), true;
}

struct DialResult {
    sock: i64      = -1,
    ip:   u8[..64] = [],
}

fn build_proxy_basic_auth(p_user: const u8[:], p_pass: const u8[:], out_auth: u8[..256]&) -> bool {
    out_auth.clear();
    // RFC 7617 Section 2: Permit empty user-id when password is present (e.g. http://:secret@proxy).
    guard p_user.len > 0 || p_pass.len > 0 else { return true; }
    var cred_raw: u8[..160] = [];
    defer core::secure_zeroize_slice(cred_raw[..]);
    guard cred_raw.try_append(p_user) && cred_raw.try_push(':') && cred_raw.try_append(p_pass) else {
        return false;
    }
    var cred_b64: u8[..224] = [];
    defer core::secure_zeroize_slice(cred_b64[..]);
    core::base64_encode(cred_raw[..], cred_b64);
    guard cred_b64.len > 0 && out_auth.try_append("Basic ") && out_auth.try_append(cred_b64[..]) else {
        core::secure_zeroize_slice(out_auth[..]);
        out_auth.clear();
        return false;
    }
    return true;
}

fn dial_https_proxy_tunnel(
    session:     const client::Session&,
    raw_sock:    i64,
    proxy_host:  const u8[:],
    proxy_port:  u16,
    host_str:    const u8[:],
    port_num:    u16,
    proxy_auth:  const u8[:],
    eff_timeout: u32,
    now_sec:     i64,
) -> i64, http::Error {
    var outer_t, tls_err = establish_https_proxy_transport(
        session, raw_sock, proxy_host, eff_timeout, now_sec, proxy_port,
    );
    guard http::ok(tls_err) else {
        net::fd_close(raw_sock);
        return -1, tls_err;
    }
    let c_err = net::http_connect_transport_handshake(
        outer_t, host_str, port_num, proxy_auth, "goose-wing/1.0", eff_timeout,
    );
    guard c_err == net::ConnectTunnelError.None else {
        outer_t.close();
        return -1, http::make_error(rfc::STATUS_BAD_GATEWAY, "transport", "HTTPS CONNECT tunnel failed");
    }
    let tun_fd, ok_tun = net::alloc_tunnel_fd(outer_t);
    guard ok_tun else {
        outer_t.close();
        return -1, http::make_error(rfc::STATUS_BAD_GATEWAY, "transport", "TLS tunnel descriptor table full");
    }
    return tun_fd, http::Error { .. };
}

fn apply_session_tcp_opts(session: const client::Session&, sock: i64, is_ipv6: bool = false) {
    let _ = net::tcp_set_nodelay(sock, session.tcp_nodelay);
    if session.write_timeout_ms > 0 {
        let _ = net::tcp_set_user_timeout(sock, min(session.write_timeout_ms, 0xFFFFFFFF) as u32);
    }
    if session.tcp_keepalive_idle_sec > 0 &&
        session.tcp_keepalive_intvl_sec > 0 &&
        session.tcp_keepalive_cnt > 0 {
        let _ = net::tcp_set_keepalive(
            sock,
            session.tcp_keepalive_idle_sec,
            session.tcp_keepalive_intvl_sec,
            session.tcp_keepalive_cnt,
        );
    }
    let shaping = fingerprint::to_wire_shaping_config(session.profile_spec);
    if shaping.tcp.ecn {
        let _ = net::tcp_set_ecn(sock, 2);
    }
    let custom_tcp = session.profile != fingerprint::Profile.Wing &&
        session.profile != fingerprint::Profile.None &&
        session.profile != fingerprint::Profile.Custom;
    if custom_tcp {
        if shaping.tcp.ttl > 0 {
            let _ = net::tcp_set_ttl(sock, shaping.tcp.ttl, is_ipv6);
        }
        if shaping.tcp.mss > 0 {
            let _ = net::tcp_set_mss(sock, shaping.tcp.mss);
        }
        if shaping.tcp.receive_buffer_size > 0 {
            let _ = net::tcp_set_rcvbuf(sock, shaping.tcp.receive_buffer_size);
        }
    }
}

fn build_session_tcp_opts(
    session:    const client::Session&,
    dst_ip:     const u8[:],
    dst_port:   u16,
    eff_tmo_ms: u32,
) -> net::TcpConnectOptions {
    let shaping = fingerprint::to_wire_shaping_config(session.profile_spec);
    let custom_tcp = session.profile != fingerprint::Profile.Wing &&
        session.profile != fingerprint::Profile.None &&
        session.profile != fingerprint::Profile.Custom;
    let user_tmo = if session.write_timeout_ms > 0 {
        min(session.write_timeout_ms, 0xFFFFFFFF) as u32
    } else {
        eff_tmo_ms
    };
    let rcv_sz = if custom_tcp && shaping.tcp.receive_buffer_size > 0 {
        shaping.tcp.receive_buffer_size
    } else {
        0
    };
    var opts = net::TcpConnectOptions {
        dst_ip:              dst_ip,
        dst_port:            dst_port,
        ttl:                 if custom_tcp && shaping.tcp.ttl > 0 { shaping.tcp.ttl } else { 0 },
        mss:                 if custom_tcp && shaping.tcp.mss > 0 { shaping.tcp.mss } else { 0 },
        rcvbuf:              rcv_sz,
        tcp_nodelay:         session.tcp_nodelay,
        keepalive_idle_sec:  session.tcp_keepalive_idle_sec,
        keepalive_intvl_sec: session.tcp_keepalive_intvl_sec,
        keepalive_cnt:       session.tcp_keepalive_cnt,
        user_timeout_ms:     user_tmo,
        ip_family:           session.ip_family,
        ..
    };
    let _ = opts.local_bind_addr.try_set(session.local_bind_addr[..]);
    return opts;
}

fn dial_session_tcp(
    session:    const client::Session&,
    host:       const u8[:],
    port:       u16,
    timeout_ms: u32,
) -> i64 {
    let sock = net::tcp_connect_ex(host, port, timeout_ms, session.ip_family, session.local_bind_addr[..]);
    guard sock > 0 else { return -1; }
    apply_session_tcp_opts(session, sock, host.contains_byte(':'));
    return sock;
}

fn dial_session_tcp_ip(
    session:    const client::Session&,
    ip:         const u8[:],
    port:       u16,
    timeout_ms: u32,
) -> i64 {
    let sock = net::tcp_connect_ip(ip, port, timeout_ms, session.ip_family, session.local_bind_addr[..]);
    guard sock > 0 else { return -1; }
    apply_session_tcp_opts(session, sock, ip.contains_byte(':'));
    return sock;
}

fn perform_socks5_proxy_handshake(
    sock:        i64,
    ps:          const net::ProxyServer&,
    host_str:    const u8[:],
    candidates:  const net::DnsCandidate[:],
    port_num:    u16,
    p_user:      const u8[:],
    p_pass:      const u8[:],
    eff_timeout: u32,
) -> net::Socks5Error {
    if ps.scheme == net::ProxyScheme.Socks5 {
        for &c in candidates {
            let eff_port = if c.port > 0 { c.port } else { port_num };
            return net::socks5_client_handshake(sock, ps.scheme, c.ip[..], eff_port, p_user, p_pass, eff_timeout);
        }
    }
    return net::socks5_client_handshake(sock, ps.scheme, host_str, port_num, p_user, p_pass, eff_timeout);
}

fn dial_proxy_hop(
    session:     const client::Session&,
    proxy_url:   const u8[:],
    ps:          const net::ProxyServer&,
    host_str:    const u8[:],
    port_num:    u16,
    candidates:  const net::DnsCandidate[:],
    eff_timeout: u32,
    now_sec:     i64,
) -> DialResult, http::Error {
    var res = DialResult { .. };
    let sock = dial_session_tcp(session, ps.host[..], ps.port, eff_timeout);
    guard sock > 0 else {
        return res, http::make_error(rfc::STATUS_BAD_GATEWAY, "transport", "Proxy TCP connect failed");
    }
    var proxy_ready = false;
    defer if !proxy_ready { net::fd_close(sock); };
    let p_url, _ = url::parse(proxy_url);
    let p_user = p_url.username();
    let p_pass = p_url.password();
    if ps.scheme == net::ProxyScheme.Socks5 || ps.scheme == net::ProxyScheme.Socks5h {
        let s_err = perform_socks5_proxy_handshake(
            sock, ps, host_str, candidates, port_num, p_user, p_pass, eff_timeout,
        );
        guard s_err == net::Socks5Error.None else {
            return res, http::make_error(rfc::STATUS_BAD_GATEWAY, "transport", "SOCKS5 handshake failed");
        }
        proxy_ready = true;
        res.sock = sock;
        let _ = res.ip.try_set(ps.host[..]);
        return res, http::Error { .. };
    }
    var proxy_auth: u8[..256] = [];
    defer core::secure_zeroize_slice(proxy_auth[..]);
    guard build_proxy_basic_auth(p_user, p_pass, proxy_auth) else {
        return res, http::make_error(rfc::STATUS_BAD_REQUEST, "proxy", "Proxy credentials exceed capacity");
    }
    if ps.scheme == net::ProxyScheme.Https {
        proxy_ready = true;
        let tun_fd, h_err = dial_https_proxy_tunnel(
            session, sock, ps.host[..], ps.port, host_str, port_num, proxy_auth[..], eff_timeout, now_sec,
        );
        guard http::ok(h_err) else { return res, h_err; }
        res.sock = tun_fd;
        let _ = res.ip.try_set(ps.host[..]);
        return res, http::Error { .. };
    }
    let c_err = net::http_connect_client_handshake(
        sock, host_str, port_num, proxy_auth[..], "goose-wing/1.0", eff_timeout,
    );
    guard c_err == net::ConnectTunnelError.None else {
        return res, http::make_error(rfc::STATUS_BAD_GATEWAY, "transport", "HTTP CONNECT tunnel failed");
    }
    proxy_ready = true;
    res.sock = sock;
    let _ = res.ip.try_set(ps.host[..]);
    return res, http::Error { .. };
}

inline fn tick_attempt_cadence(mgr: net::AttemptManager&, now_ms: i64) {
    let _ = mgr.tick_attempt_manager(goose_core::add_sat_i64(now_ms, mgr.effective_cad_ms));
}

fn launch_he_candidate_attempt(
    session:     const client::Session&,
    epfd:        i64,
    cand:        const net::DnsCandidate&,
    slot:        i64,
    fds:         i64[16]&,
    active_cnt:  i64&,
    eff_timeout: u32,
) -> i64 {
    var st:       i32 = -1;
    var err_code: i32 = 0;
    let opts = build_session_tcp_opts(session, cand.ip[..], cand.port, eff_timeout);
    let fd = net::tcp_connect_with_options(opts, st, err_code);
    if st == 0 && fd > 0 {
        let _ = net::tcp_set_nonblocking(fd, false);
        apply_session_tcp_opts(session, fd, cand.ip[..].contains_byte(':'));
        return fd;
    }
    if st == 1 && fd > 0 && epfd >= 0 && slot >= 0 && slot < 16 &&
        net::epoll_add(epfd, fd, net::EPOLL_WRITE, slot as u64) {
        fds[slot] = fd;
        active_cnt += 1;
        return 0;
    }
    if fd > 0 {
        net::fd_close(fd);
    }
    return 0;
}

fn poll_he_candidate_round(
    session:    const client::Session&,
    epfd:       i64,
    candidates: const net::DnsCandidate[:],
    fds:        i64[16]&,
    active_cnt: i64&,
    wait_ms:    i32,
    out_ip:     u8[..64]&,
) -> i64 {
    var ready_fds:  i64[..16] = [];
    var ready_tags: u64[..16] = [];
    let n = net::epoll_wait(epfd, ready_fds, ready_tags, wait_ms);
    guard n > 0 else { return 0; }
    let limit = min(n as i64, ready_tags.len);
    var r_idx: i64 = 0;
    for &t in ready_tags {
        if r_idx >= limit { break; }
        r_idx += 1;
        let slot = t as i64;
        guard slot >= 0 && slot < candidates.len && slot < 16 && fds[slot] > 0 else { continue; }
        let fd = fds[slot];
        let _ = net::epoll_del(epfd, fd);
        fds[slot] = -1;
        if active_cnt > 0 { active_cnt -= 1; }
        if net::tcp_connect_status(fd) == 0 {
            let _ = net::tcp_set_nonblocking(fd, false);
            guard slot >= 0 && slot < candidates.len else {
                net::fd_close(fd);
                return 0;
            }
            let cand .= candidates[slot];
            apply_session_tcp_opts(session, fd, cand.ip[..].contains_byte(':'));
            let _ = out_ip.try_set(cand.ip[..]);
            return fd;
        }
        net::fd_close(fd);
    }
    return 0;
}

fn run_he_race_epoll_loop(
    session:     const client::Session&,
    epfd:        i64,
    candidates:  const net::DnsCandidate[:],
    fds:         i64[16]&,
    mgr:         net::AttemptManager&,
    eff_timeout: u32,
    now_ms:      i64,
    out_res:     DialResult&,
) -> bool {
    let max_cands = min(candidates.len, 16);
    let start_ns = max(core::sim_now_ns(), 0);
    let tmo_ms: i64 = if eff_timeout > 0 { eff_timeout } else { 5000 };
    let deadline_ns = goose_core::add_sat_i64(start_ns, goose_core::mul_sat_i64(tmo_ms, 1000000));
    let cad_ns = goose_core::mul_sat_i64(max(mgr.effective_cad_ms, rfc::HE_ABSOLUTE_FLOOR_CAD_MS), 1000000);
    var next_idx:   i64 = 0;
    var active_cnt: i64 = 0;
    var next_launch_ns = start_ns;
    loop {
        let cur_ns = max(core::sim_now_ns(), 0);
        guard cur_ns < deadline_ns else { return false; }
        if next_idx >= 0 && next_idx < max_cands && next_idx < candidates.len &&
            (active_cnt == 0 || cur_ns >= next_launch_ns) {
            let cand .= candidates[next_idx];
            let imm_fd = launch_he_candidate_attempt(
                session, epfd, cand, next_idx, fds, active_cnt, eff_timeout,
            );
            if imm_fd > 0 {
                out_res.sock = imm_fd;
                let _ = out_res.ip.try_set(cand.ip[..]);
                return true;
            }
            next_idx += 1;
            let now_l = max(core::sim_now_ns(), 0);
            next_launch_ns = if now_l <= goose_core::I64_MAX - cad_ns { now_l + cad_ns } else { goose_core::I64_MAX };
        }
        guard active_cnt > 0 || next_idx < max_cands else { return false; }
        var wake_ns = deadline_ns;
        if next_idx < max_cands && next_launch_ns < wake_ns { wake_ns = next_launch_ns; }
        let cur_w = max(core::sim_now_ns(), 0);
        let rem_ns = if wake_ns > cur_w { wake_ns - cur_w } else { 0 };
        let wait_ms = min(max(div_euclid(rem_ns + 999999, 1000000), 1), 250) as i32;
        let win_fd = poll_he_candidate_round(session, epfd, candidates, fds, active_cnt, wait_ms, out_res.ip);
        if win_fd > 0 {
            out_res.sock = win_fd;
            return true;
        }
        let cad_now = if now_ms <= goose_core::I64_MAX - rfc::HE_DEFAULT_CAD_MS {
            now_ms + rfc::HE_DEFAULT_CAD_MS
        } else {
            goose_core::I64_MAX
        };
        tick_attempt_cadence(mgr, cad_now);
    }
}

fn race_ssrf_candidates_happy_eyeballs(
    session:     const client::Session&,
    candidates:  const net::DnsCandidate[:],
    eff_timeout: u32,
    now_ms:      i64,
    out_res:     DialResult&,
) -> bool, bool {
    guard candidates.len > 0 else { return false, false; }
    if candidates.len == 1 {
        for &cand in candidates {
            let sock = dial_session_tcp_ip(session, cand.ip[..], cand.port, eff_timeout);
            guard sock > 0 else { return false, true; }
            out_res.sock = sock;
            let _ = out_res.ip.try_set(cand.ip[..]);
            return true, true;
        }
    }
    let epfd = net::epoll_create();
    guard epfd >= 0 else { return false, false; }
    var fds: i64[16] = [-1; 16];
    defer {
        for &fd in fds {
            if fd > 0 {
                let _ = net::epoll_del(epfd, fd);
                net::fd_close(fd);
                fd = -1;
            }
        }
        net::epoll_close(epfd);
    };
    var mgr = net::new_attempt_manager();
    mgr.start_attempt_race(candidates, now_ms);
    let won = run_he_race_epoll_loop(session, epfd, candidates, fds, mgr, eff_timeout, now_ms, out_res);
    return won, true;
}

fn dial_live_tcp_or_proxy(
    session:     const client::Session&,
    proxy_url:   const u8[:],
    proxy_chain: const net::ProxyChain&,
    host_str:    const u8[:],
    port_num:    u16,
    candidates:  const net::DnsCandidate[:],
    eff_timeout: u32,
    now_sec:     i64,
    now_ms:      i64,
) -> DialResult, http::Error {
    if !proxy_chain.is_direct && proxy_chain.servers.len > 0 {
        return dial_proxy_hop(
            session, proxy_url, proxy_chain.servers[0], host_str, port_num, candidates, eff_timeout, now_sec,
        );
    }
    var res = DialResult { .. };
    let won, attempted = race_ssrf_candidates_happy_eyeballs(session, candidates, eff_timeout, now_ms, res);
    if won {
        return res, http::Error { .. };
    }
    if attempted {
        return DialResult { .. }, http::make_error(rfc::STATUS_BAD_GATEWAY, "transport", "TCP connect failed");
    }
    if !session.ssrf_guard.enabled &&
        !session.enable_dot &&
        !session.enable_doh &&
        session.local_bind_addr.len == 0 &&
        session.ip_family == net::IpFamily.Auto &&
        session.resolve_overrides.len == 0 {
        var win_ip: u8[..64] = [];
        let he_sock = net::tcp_connect_happy_eyeballs(host_str, port_num, win_ip, eff_timeout);
        if he_sock > 0 {
            let _ = net::tcp_set_nonblocking(he_sock, false);
            apply_session_tcp_opts(session, he_sock, win_ip[..].contains_byte(':'));
            res.sock = he_sock;
            let _ = res.ip.try_set(win_ip[..]);
            return res, http::Error { .. };
        }
    }
    for &cand in candidates {
        let sock = dial_session_tcp_ip(session, cand.ip[..], cand.port, eff_timeout);
        if sock > 0 {
            res.sock = sock;
            let _ = res.ip.try_set(cand.ip[..]);
            return res, http::Error { .. };
        }
    }
    return DialResult { .. }, http::make_error(rfc::STATUS_BAD_GATEWAY, "transport", "TCP connect failed");
}

struct PooledDialSpec {
    proxy_url:          const u8[:] = "",
    host_str:           const u8[:] = "",
    ech_list:           const u8[:] = "",
    port_num:           u16         = 0,
    is_https:           bool        = false,
    connect_timeout_ms: u32         = 0,
    tls_timeout_ms:     u32         = 0,
    now_sec:            i64         = 0,
    now_ms:             i64         = 0,
    now_ns:             i64         = 0,
}

fn register_dialed_socket_to_pool(
    session:     client::Session&,
    pool_key:    const net::PoolKey&,
    proxy_chain: const net::ProxyChain&,
    sock:        i64,
    dial_ip:     const u8[:],
    spec:        const PooledDialSpec&,
) -> i32, http::Error {
    if proxy_chain.is_direct {
        let win_fam = if dial_ip.contains_byte(':') {
            net::AddressFamily.IPv6
        } else {
            net::AddressFamily.IPv4
        };
        net::record_preferred_family(session.af_cache, spec.host_str, win_fam, spec.now_sec);
    }

    var t = net::Transport.Disconnected;
    var neg_proto = net::NegotiatedProtocol.Http11;
    if spec.is_https {
        // Defense(tls-ticket-port-nik): Key TLS 1.3 PSK tickets on port and full PoolKey partition/auth binding.
        var t_hash = resolve_tls_tenant_hash(session, 0);
        t_hash = core::hash_combine_u64(t_hash, pool_key.partition_key.nonce);
        t_hash = core::hash_combine_u64(
            t_hash,
            core::wyhash64(
                pool_key.partition_key.top_frame_site[..],
                pool_key.partition_key.network_isolation_partition,
            ),
        );
        t_hash = core::hash_combine_u64(t_hash, pool_key.tls_and_dns_policy.tenant_id_hash);
        t_hash = core::hash_combine_u64(t_hash, pool_key.tls_and_dns_policy.socket_auth_binding);
        t_hash = core::hash_combine_u64(t_hash, pool_key.tls_and_dns_policy.proxy_creds_hash);
        if t_hash == 0 { t_hash = 1; }
        let https_t, https_proto, tls_err = establish_https_transport(
            session, sock, spec.host_str, spec.ech_list, spec.tls_timeout_ms, spec.now_sec, "", spec.port_num, t_hash,
        );
        guard http::ok(tls_err) else {
            net::fd_close(sock);
            return -1, tls_err;
        }
        t = https_t;
        neg_proto = https_proto;
    } else {
        if session.http2_prior_knowledge {
            neg_proto = net::NegotiatedProtocol.Http2;
        }
        t = net::Transport.Tcp { fd: sock };
    }
    let max_streams: i32 = if neg_proto == net::NegotiatedProtocol.Http2 { 100 } else { 1 };
    let conn_id = net::register_transport(
        session.pool, pool_key, neg_proto, t, dial_ip, max_streams, spec.now_ns,
    );
    guard conn_id > 0 else {
        t.close();
        return -1, http::make_error(rfc::STATUS_BAD_GATEWAY, "transport", "connection pool registration failed");
    }
    return conn_id, http::Error { .. };
}

fn establish_pooled_connection(
    session:        client::Session&,
    pool_key:       const net::PoolKey&,
    proxy_chain:    const net::ProxyChain&,
    dns_candidates: const net::DnsCandidate[:],
    spec:           const PooledDialSpec&,
) -> i32, http::Error {
    let cap_connect_tls = spec.is_https && session.tls_handshake_timeout_ms <= 0 &&
        session.connect_timeout_ms > 0 && spec.connect_timeout_ms > 0;
    let conn_dl_ns = if cap_connect_tls {
        goose_core::add_sat_i64(core::sim_now_ns(), goose_core::mul_sat_i64(spec.connect_timeout_ms, 1000000))
    } else {
        0
    };
    let dial_res, dial_err = dial_live_tcp_or_proxy(
        session,
        spec.proxy_url,
        proxy_chain,
        spec.host_str,
        spec.port_num,
        dns_candidates,
        spec.connect_timeout_ms,
        spec.now_sec,
        spec.now_ms,
    );
    guard http::ok(dial_err) else { return -1, dial_err; }
    var eff_spec = spec;
    if cap_connect_tls {
        let rem_ns = goose_core::sub_sat_i64(conn_dl_ns, core::sim_now_ns());
        guard rem_ns > 0 else {
            net::fd_close(dial_res.sock);
            return -1, http::make_error(rfc::STATUS_GATEWAY_TIMEOUT, "tls", "connect timeout exhausted before TLS");
        }
        let rem_ms = min(max(div_euclid(rem_ns, 1000000), 1), spec.connect_timeout_ms) as u32;
        eff_spec.tls_timeout_ms = min(eff_spec.tls_timeout_ms, rem_ms);
    }
    return register_dialed_socket_to_pool(
        session, pool_key, proxy_chain, dial_res.sock, dial_res.ip[..], eff_spec,
    );
}

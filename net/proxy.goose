// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Module: ProxyChain — proxy scheme, node specification, and ordered forwarding chain.
// ============================================================================
// Proxy Chain & NO_PROXY Rules (net/proxy.goose)
// ----------------------------------------------------------------------------
//   ProxyScheme + ProxyServer -> ProxyChain (Direct or ordered hops)
//     -> proxy_chain_equals / matches_no_proxy_rule / should_bypass_proxy
//
// Usage:
//   let chain = net::new_direct_proxy_chain();
//   let bypass = net::should_bypass_proxy("localhost", 80, "localhost,127.0.0.1");
// ============================================================================
namespace wing_net;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;

namespace core = wing_core;

// Protocol scheme of a single proxy hop in ProxyServer and ProxyChain.
// Unlike PoolScheme (which identifies origin URL schemes) or Transport (which
// describes direct/tunneled wire framing), ProxyScheme names the client-to-proxy
// protocol configured on a forwarding route. Default value on ProxyServer is
// Direct. In net/proxy.goose, only Direct is inspected directly (by
// new_single_proxy_chain to set is_direct); callers handle hop dialing.
enum ProxyScheme {
    // No proxy hop; connect directly to the origin host.
    Direct,
    // Plaintext HTTP proxy (CONNECT tunnel for TLS or absolute-form request).
    Http,
    // HTTP proxy reached over TLS (HTTPS proxy tunnel).
    Https,
    // SOCKS4 proxy with client-side DNS resolution.
    Socks4,
    // SOCKS4a proxy forwarding domain names for proxy-side DNS resolution.
    Socks4a,
    // SOCKS5 proxy (RFC 1928) with client-side DNS or IP target addressing.
    Socks5,
    // SOCKS5 proxy forwarding domain names for proxy-side DNS resolution.
    Socks5h,
}

// Specification of a single proxy node.
struct ProxyServer {
    scheme:           ProxyScheme = ProxyScheme.Direct,
    host:             u8[..256]   = [],
    port:             u16         = 0,
    proxy_creds_hash: u64         = 0,
    overflowed:       bool        = false,
}

fn new_proxy_server(
    scheme_val:       ProxyScheme,
    host_str:         const u8[:],
    port_num:         u16,
    proxy_creds_hash: u64 = 0,
) -> ProxyServer {
    var ps = ProxyServer { scheme: scheme_val, port: port_num, proxy_creds_hash: proxy_creds_hash, .. };
    if ps.host.try_set(host_str) {
        to_lower(ps.host[..]);
    } else {
        ps.overflowed = true;
    }
    return ps;
}

fn proxy_server_equals(a: const ProxyServer&, b: const ProxyServer&) -> bool {
    guard !a.overflowed && !b.overflowed else { return false; }
    return a.scheme == b.scheme &&
           a.port == b.port &&
           a.proxy_creds_hash == b.proxy_creds_hash &&
           a.host[..].eq_ascii_fold(b.host[..]);
}

// Ordered proxy chain (direct or multi-hop forwarding route).
struct ProxyChain {
    servers:   ProxyServer[..4] = [],
    is_direct: bool             = true,
}

fn new_direct_proxy_chain() -> ProxyChain {
    return ProxyChain { is_direct: true, .. };
}

fn new_single_proxy_chain(ps: ProxyServer) -> ProxyChain {
    var pc = ProxyChain { is_direct: (ps.scheme == ProxyScheme.Direct), .. };
    pc.servers.push(ps);
    return pc;
}

fn proxy_chain_equals(a: const ProxyChain&, b: const ProxyChain&) -> bool {
    if a.is_direct != b.is_direct { return false; }
    if a.is_direct && b.is_direct { return true; }
    if a.servers.len != b.servers.len { return false; }
    let n = min(a.servers.len, b.servers.len);
    for i in n {
        if !a.servers[i].proxy_server_equals(b.servers[i]) { return false; }
    }
    return true;
}

inline fn strip_ipv6_brackets_host(s: const u8[:]) -> const u8[:] {
    if s.len >= 2 && s[0] == '[' && s[s.len - 1] == ']' {
        return s[1..^1];
    }
    return s;
}

fn split_bracketed_no_proxy_host_port(entry: const u8[:]) -> const u8[:], u16, bool {
    let close_idx = entry.index_of_byte(']');
    guard close_idx > 0 && close_idx < entry.len else { return entry, 0, false; }
    let host_part = entry[1..close_idx];
    let colon_pos = close_idx + 1;
    guard colon_pos < entry.len && entry[colon_pos] == ':' else {
        return host_part, 0, colon_pos == entry.len;
    }
    let port_val, ok_p = entry[(colon_pos + 1)..].parse_u32_dec();
    guard ok_p && port_val > 0 && port_val <= 65535 else { return host_part, 0, false; }
    return host_part, port_val as u16, true;
}

fn split_no_proxy_host_port(entry: const u8[:]) -> const u8[:], u16, bool {
    if entry.len >= 2 && entry[0] == '[' {
        return split_bracketed_no_proxy_host_port(entry);
    }
    if entry.contains_byte('/') {
        return entry, 0, true;
    }
    let first_colon = entry.index_of_byte(':');
    let last_colon = entry.last_index_of_byte(':');
    if first_colon > 0 && first_colon == last_colon && first_colon < entry.len {
        let h = entry[..first_colon];
        let p_str = entry[(first_colon + 1)..];
        let port_val, ok_p = p_str.parse_u32_dec();
        guard ok_p && port_val > 0 && port_val <= 65535 else { return entry, 0, false; }
        return h, port_val as u16, true;
    }
    return entry, 0, true;
}

inline fn matches_ipv4_cidr_rule(host_ip: const u8[4]&, cidr_rule: const u8[:]) -> bool {
    let base_str, prefix_str, has_slash = cidr_rule.split_once_byte('/');
    guard has_slash else { return false; }
    let base_ip, ok_base = url::parse_ipv4_octets(base_str);
    let prefix_u32, ok_p = prefix_str.parse_u32_dec();
    guard ok_base && ok_p && prefix_u32 <= 32 else { return false; }
    if prefix_u32 == 0 { return true; }
    let host_u32 = goose_core::read_be_u32(host_ip[..], 0);
    let net_u32 = goose_core::read_be_u32(base_ip[..], 0);
    let shift: u32 = 32 - prefix_u32;
    let mask:  u32 = if shift >= 32 { 0 } else { (0xFFFFFFFF << shift) };
    return (host_u32 & mask) == (net_u32 & mask);
}

// Evaluates whether a single trimmed `NO_PROXY` token matches `host:port`.
fn matches_no_proxy_rule(host: const u8[:], port: u16, rule_raw: const u8[:]) -> bool {
    let rule = rule_raw.trim_ascii_space();
    guard rule.len > 0 else { return false; }
    if rule == "*" { return true; }

    let pattern_raw, rule_port, ok_rule = split_no_proxy_host_port(rule);
    guard ok_rule else { return false; }
    if rule_port != 0 && port != 0 && port != rule_port {
        return false;
    }

    let clean_host = strip_ipv6_brackets_host(host.trim_end_byte('.'));
    guard clean_host.len > 0 else { return false; }

    if pattern_raw.contains_byte('/') {
        let host_ip4, is_v4 = url::parse_ipv4_octets(clean_host);
        guard is_v4 else { return false; }
        return matches_ipv4_cidr_rule(host_ip4, pattern_raw);
    }

    let pat = pattern_raw.trim_start_byte('.').trim_end_byte('.');
    guard pat.len > 0 else { return false; }
    if clean_host.eq_ascii_fold(pat) { return true; }
    guard clean_host.len > pat.len && clean_host.ends_with_fold(pat) else { return false; }
    let dot_idx = clean_host.len - pat.len - 1;
    return dot_idx >= 0 && dot_idx < clean_host.len && clean_host[dot_idx] == '.';
}

// Checks whether `host:port` matches a comma-separated `NO_PROXY` bypass list
// supporting `*`, domain suffix (`.example.com` or `example.com`), `host:port`, and IPv4 CIDRs.
fn should_bypass_proxy(host: const u8[:], port: u16, no_proxy_list: const u8[:]) -> bool {
    guard host.len > 0 && no_proxy_list.len > 0 else { return false; }
    var tok = goose_core::make_byte_tokenizer(no_proxy_list, ',');
    for _ in 256 {
        let item, more = goose_core::token_next(tok);
        guard more else { break; }
        if matches_no_proxy_rule(host, port, item) {
            return true;
        }
    }
    return false;
}

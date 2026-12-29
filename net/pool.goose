// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Resilient connection pooling, 5-dimensional PoolKey partitioning,
// two-slice WantQueue, liveness health checks, and HTTP/2 IP coalescing.
// ============================================================================
// Partitioned Client Connection Pool (net/pool.goose)
// ----------------------------------------------------------------------------
//   PoolKey (scheme, origin, proxy, NAK, TLS/DNS policy) -> ConnectionGroup
//     -> acquire_pooled_connection / h2 coalescing / release_connection
//
// Usage:
//   var pool = net::new_stream_pool();
//   let id, hit = net::acquire_pooled_connection(pool, key, ip, now_ns);
// ============================================================================
namespace wing_net;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core;
import .isolation;
import .want_queue;
import .proxy;
import .tcp;
import .transport;
import .udp;
import .internal;
import .pool_internal;
import rfc.psl;

namespace core = wing_core;
namespace net_internal = wing_net_internal;
namespace rfc = wing_rfc;
namespace tls = wing_tls;

// ---- pool key dimensions & enums ----------------------------------------

// Origin URL scheme used to partition PoolKey and ConnectionGroup entries.
// Unlike ProxyScheme (client-to-proxy protocol), PoolScheme identifies the
// target origin transport. pool_key_equals compares PoolScheme strictly so
// plaintext H2c never reuses an Https slot. Default on PoolKey is Http.
enum PoolScheme {
    // Plaintext HTTP/1.1 origin (non-cryptographic).
    Http,
    // HTTP over TLS (ALPN h2 or http/1.1). Eligible for HTTP/2 IP coalescing
    // and HTTPS ALPN probe gating.
    Https,
    // Plaintext WebSocket origin (non-cryptographic). normalize_preconnect_scheme
    // maps this to Http for preconnect pooling.
    Ws,
    // WebSocket over TLS. normalize_preconnect_scheme maps this to Https for
    // preconnect pooling.
    Wss,
    // Cleartext HTTP/2 (RFC 9113). Non-cryptographic; kept isolated from Https
    // and Http in PoolKey equality checks.
    H2c,
}

// Returns whether the scheme requires cryptographic TLS transport.
fn is_cryptographic_scheme(scheme_val: PoolScheme) -> bool {
    return scheme_val == PoolScheme.Https || scheme_val == PoolScheme.Wss;
}

// Normalizes WebSocket schemes to their underlying HTTP counterparts for preconnect.
fn normalize_preconnect_scheme(scheme_val: PoolScheme) -> PoolScheme {
    return match scheme_val {
        Ws => PoolScheme.Http,
        Wss => PoolScheme.Https,
        _ => scheme_val,
    };
}

// Target origin endpoint (canonical host and TCP/UDP port).
struct OriginEndpoint {
    host:       u8[..256] = [],
    port:       u16       = 80,
    overflowed: bool      = false,
}

fn new_origin_endpoint(host_str: const u8[:], port_num: u16) -> OriginEndpoint {
    var ep = OriginEndpoint { port: port_num, .. };
    if !net_internal::set_canonical_host(ep.host, host_str) {
        ep.overflowed = true;
    }
    return ep;
}

fn origin_endpoint_equals(a: const OriginEndpoint&, b: const OriginEndpoint&) -> bool {
    guard !a.overflowed && !b.overflowed else { return false; }
    return a.port == b.port && a.host[..].eq_ascii_fold(b.host[..]);
}

// Client privacy mode stored in TlsAndDnsPolicy to isolate pooled sockets
// (Chromium PrivacyMode parity). In net/pool.goose, all four variants are
// compared strictly by tls_and_dns_policy_equals; credential/cert behavior is
// enforced by higher layers. Default is Disabled.
enum PrivacyMode {
    // Standard connection mode allowing credentials and client certificates.
    Disabled,
    // Privacy mode enabled; sockets stay isolated from Disabled connections.
    Enabled,
    // Privacy mode enabled without presenting client TLS certificates.
    EnabledWithoutClientCerts,
    // Privacy mode enabled while allowing partitioned state (separate pool key).
    EnabledPartitionedStateAllowed,
}

// DNS-over-HTTPS (DoH) policy stored in TlsAndDnsPolicy to prevent reusing
// sockets resolved under different DNS privacy settings. In net/pool.goose,
// all three variants are compared strictly by tls_and_dns_policy_equals; DoH
// execution itself lives in dns/. Default is Allow.
enum SecureDnsPolicy {
    // Permit DNS-over-HTTPS resolution when configured.
    Allow,
    // Disallow DNS-over-HTTPS for this connection group.
    Disable,
    // Connection is used to bootstrap a DoH resolver itself.
    Bootstrap,
}

// TLS and DNS security policies affecting connection compatibility.
struct TlsAndDnsPolicy {
    privacy_mode:                 PrivacyMode     = PrivacyMode.Disabled,
    secure_dns_policy:            SecureDnsPolicy = SecureDnsPolicy.Allow,
    disable_cert_network_fetches: bool            = false,
    target_network_id:            u64             = 0,
    tls_policy_hash:              u64             = 0,
    tenant_id_hash:               u64             = 0,
    socket_auth_binding:          u64             = 0,
    proxy_creds_hash:             u64             = 0,
    has_mtls_or_custom_ca:        bool            = false,
    cert_valid:                   bool            = true,
}

fn tls_and_dns_policy_equals(a: const TlsAndDnsPolicy&, b: const TlsAndDnsPolicy&) -> bool {
    return a.privacy_mode == b.privacy_mode &&
           a.secure_dns_policy == b.secure_dns_policy &&
           a.disable_cert_network_fetches == b.disable_cert_network_fetches &&
           a.target_network_id == b.target_network_id &&
           a.tls_policy_hash == b.tls_policy_hash &&
           a.tenant_id_hash == b.tenant_id_hash &&
           a.socket_auth_binding == b.socket_auth_binding &&
           a.proxy_creds_hash == b.proxy_creds_hash &&
           a.has_mtls_or_custom_ca == b.has_mtls_or_custom_ca &&
           a.cert_valid == b.cert_valid;
}

// 5-dimensional composite key isolating sockets in the connection pool.
struct PoolKey {
    scheme:             PoolScheme              = PoolScheme.Http,
    origin_endpoint:    OriginEndpoint          = OriginEndpoint { .. },
    proxy_chain:        ProxyChain              = ProxyChain { .. },
    partition_key:      NetworkAnonymizationKey = NetworkAnonymizationKey { .. },
    tls_and_dns_policy: TlsAndDnsPolicy         = TlsAndDnsPolicy { .. },
}

fn new_pool_key(
    scheme_val:    PoolScheme,
    host_str:      const u8[:],
    port_num:      u16,
    proxy_val:     ProxyChain,
    partition_val: NetworkAnonymizationKey,
    policy_val:    TlsAndDnsPolicy,
) -> PoolKey {
    return PoolKey {
        scheme:             scheme_val,
        origin_endpoint:    new_origin_endpoint(host_str, port_num),
        proxy_chain:        proxy_val,
        partition_key:      partition_val,
        tls_and_dns_policy: policy_val,
    };
}

// Defense(pool-scheme-iso): Requires exact PoolScheme match so plaintext h2c never serves https
// requests.
fn pool_key_equals(a: const PoolKey&, b: const PoolKey&) -> bool {
    if a.scheme != b.scheme { return false; }
    if !a.origin_endpoint.origin_endpoint_equals(b.origin_endpoint) { return false; }
    if !a.proxy_chain.proxy_chain_equals(b.proxy_chain) { return false; }
    if !a.partition_key.network_anonymization_key_equals(b.partition_key) { return false; }
    if !a.tls_and_dns_policy.tls_and_dns_policy_equals(b.tls_and_dns_policy) { return false; }
    return true;
}

// Computes 64-bit WyHash composite hash for PoolKey partitioning and socket grouping.
fn pool_key_hash(k: const PoolKey&) -> u64 {
    var h = net_internal::wyhash64_ascii_fold(k.origin_endpoint.host[..], k.origin_endpoint.port);
    h = core::hash_combine_u64(h, net_internal::pool_scheme_to_u64(k.scheme));
    h = core::hash_combine_u64(h, k.proxy_chain.servers.len as u64);
    for &srv in k.proxy_chain.servers {
        let sh = net_internal::wyhash64_ascii_fold(srv.host[..], srv.port);
        h = core::hash_combine_u64(h, sh);
        h = core::hash_combine_u64(h, srv.proxy_creds_hash);
    }
    h = core::hash_combine_u64(h, k.partition_key.nonce);
    let part_h = net_internal::wyhash64_ascii_fold(
        k.partition_key.top_frame_site[..],
        k.partition_key.network_isolation_partition,
    );
    h = core::hash_combine_u64(h, part_h);
    h = core::hash_combine_u64(h, k.tls_and_dns_policy.target_network_id);
    h = core::hash_combine_u64(h, k.tls_and_dns_policy.tls_policy_hash);
    h = core::hash_combine_u64(h, k.tls_and_dns_policy.tenant_id_hash);
    h = core::hash_combine_u64(h, k.tls_and_dns_policy.socket_auth_binding);
    h = core::hash_combine_u64(h, k.tls_and_dns_policy.proxy_creds_hash);
    h = core::hash_combine_u64(h, if k.tls_and_dns_policy.has_mtls_or_custom_ca { 1 } else { 0 });
    return h;
}

// ---- pooled connection & liveness checks --------------------------------

// Application protocol negotiated for a PooledConnection.
// Default on PooledConnection.protocol is Http11.
enum NegotiatedProtocol {
    // HTTP/1.1 connection; rejects reuse when unread bytes exist in rx_buf (or
    // non-TLS virtual pipes under RejectUnread) and applies H1RequestSafety.
    Http11,
    // HTTP/2 connection; eligible for HTTPS IP coalescing in
    // can_coalesce_h2_connection and resolves ProbeGateState to ResolvedHttp2.
    Http2,
    // HTTP/3 over QUIC. settle_alpn_probe resets ProbeGateState to Unprobed
    // because this gate only tracks TCP HTTP/1.1 vs HTTP/2 probes.
    Http3Quic,
}

const MAX_POOLED_HPACK_SLOTS: i64 = 4096;

// L4 occupancy bitmap for per-connection protocol header-compression slots (storage lives in wing_http2).
var g_hpack_slot_used: bool[4096] = [false; 4096];

// Active or idle pooled TCP/TLS/QUIC connection representation.
struct PooledConnection {
    conn_id:                     i32                = -1,
    key:                         PoolKey            = PoolKey { .. },
    protocol:                    NegotiatedProtocol = NegotiatedProtocol.Http11,
    transport:                   Transport          = Transport.Disconnected,
    rx_buf:                      u8[..2048]         = [],
    resolved_ip:                 u8[..64]           = [],
    san_hosts:                   u8[..128][..4]     = [],
    cert_valid:                  bool               = true,
    active_allocations:          i32                = 0,
    max_concurrent_streams:      i32                = 1,
    idle_at_ns:                  i64                = 0,
    created_at_ns:               i64                = 0,
    use_count:                   i64                = 0,
    source_exhausted:            bool               = false, // Simulates MSG_PEEK | MSG_DONTWAIT detection of EOF/FIN
    remote_rst:                  bool               = false,
    no_new_exchanges:            bool               = false,
    closed:                      bool               = false,
    hpack_slot:                  i16                = -1,
    next_h2_stream_id:           u32                = 1,
    h2_preface_sent:             bool               = false,
    h2_peer_initial_window_size: u32                = 65535,
    h2_peer_conn_send_window:    i64                = 65535,
}

// Lazily claims or returns the protocol compression slot index for `conn`.
// Returns `(slot_idx, is_newly_allocated)` so the L7 protocol layer resets tables on fresh slots.
fn acquire_hpack_slot_id(conn: PooledConnection&) -> i32, bool {
    net_internal::native_net_pool_lock();
    defer net_internal::native_net_pool_unlock();
    let cur: i64 = conn.hpack_slot;
    if cur >= 0 && cur < MAX_POOLED_HPACK_SLOTS && g_hpack_slot_used[cur] {
        return conn.hpack_slot, false;
    }
    for i in MAX_POOLED_HPACK_SLOTS {
        if !g_hpack_slot_used[i] {
            g_hpack_slot_used[i] = true;
            conn.hpack_slot = i as i16;
            return i as i32, true;
        }
    }
    return -1, false;
}

inline fn release_hpack_slot_locked(conn: PooledConnection&) {
    let idx: i64 = conn.hpack_slot;
    if idx >= 0 && idx < MAX_POOLED_HPACK_SLOTS {
        g_hpack_slot_used[idx] = false;
    }
    conn.hpack_slot = -1;
}

inline fn close_pooled_conn_fields_locked(c: PooledConnection&) {
    c.transport.close();
    release_hpack_slot_locked(c);
    c.rx_buf.clear();
    c.closed = true;
    c.no_new_exchanges = true;
}

// Releases any protocol compression slot index bound to `conn` (idempotent).
fn release_hpack_slot(conn: PooledConnection&) {
    net_internal::native_net_pool_lock();
    defer net_internal::native_net_pool_unlock();
    release_hpack_slot_locked(conn);
}

const IDLE_CONNECTION_HEALTHY_NS:   i64 = 1000000000; // 1 second threshold for extensive checks
const DEFAULT_IDLE_CONN_TIMEOUT_NS: i64 = 90000000000; // 90 seconds
const DEFAULT_DIAL_TIMEOUT_NS:      i64 = 30000000000; // 30 seconds
const DEFAULT_KEEP_ALIVE_NS:        i64 = 30000000000; // 30 seconds

const DEFAULT_MAX_SOCKETS_PER_GROUP:       i32 = 6;
const DEFAULT_MAX_SOCKETS_PER_PROXY_CHAIN: i32 = 32;
const DEFAULT_SOCKET_SOFT_CAP_PER_POOL:    i32 = 64;

inline fn pooled_conn_socket_fd(t: const Transport&) -> i64 {
    return match t {
        Tcp tcp => tcp.fd,
        Unix u => u.fd,
        Tls tl => tl.fd,
        TlsBackend tb => tb.fd,
        _ => -1,
    };
}

// Controls how is_virtual_pipe_healthy treats unread bytes sitting in an idle
// virtual pipe ring buffer during liveness probing.
enum VirtualPipeIdleMode {
    // Unread bytes mean unexpected data on an idle plaintext HTTP/1.1 pipe;
    // report unhealthy so the connection is closed.
    RejectUnread,
    // Allow unread bytes (used for multiplexed protocols or TLS-wrapped pipes
    // where bytes may be post-handshake records such as NewSessionTicket).
    AllowUnread,
}

inline fn is_virtual_pipe_healthy(
    pipe_slot: u16,
    is_b_end:  bool,
    idle_mode: VirtualPipeIdleMode,
) -> bool {
    let idx = pipe_slot as i64;
    guard idx >= 0 && idx < g_virtual_pipes.len else { return false; }
    let slot .= g_virtual_pipes[idx];
    guard slot.in_use else { return false; }
    let self_closed = if is_b_end { slot.closed_b } else { slot.closed_a };
    let peer_closed = if is_b_end { slot.closed_a } else { slot.closed_b };
    let peer_rst = if is_b_end { slot.rst_a } else { slot.rst_b };
    let readable = if is_b_end { slot.a_to_b.count } else { slot.b_to_a.count };
    guard !self_closed && !peer_rst else { return false; }
    if readable == 0 {
        return !peer_closed;
    }
    return idle_mode == VirtualPipeIdleMode.AllowUnread;
}

inline fn is_raw_tls_tunnel_healthy(raw_fd: i64) -> bool {
    if is_virtual_pipe_fd(raw_fd) {
        let ps, is_b, ok_vp = decode_virtual_pipe_fd(raw_fd);
        return ok_vp && is_virtual_pipe_healthy(ps, is_b, VirtualPipeIdleMode.AllowUnread);
    }
    guard raw_fd > 0 else { return false; }
    var peek_buf: u8[1] = [0];
    let rc = tcp_recv_peek(raw_fd, peek_buf[..]);
    return rc != 0 && rc != -1;
}

inline fn is_tunnel_fd_healthy(fd: i64, is_h1: bool) -> bool {
    let idx, ok_tun = decode_tunnel_slot_fd(fd);
    guard ok_tun && idx >= 0 && idx < g_tunnel_slots.len else { return false; }
    let s = g_tunnel_slots[idx];
    let mode = if is_h1 { VirtualPipeIdleMode.RejectUnread } else { VirtualPipeIdleMode.AllowUnread };
    return match s.kind {
        Virtual => virtual_pipe_gen_matches(s.pipe_slot, s.pipe_gen) &&
            is_virtual_pipe_healthy(s.pipe_slot, s.is_b_end, mode),
        PureTls => is_raw_tls_tunnel_healthy(s.raw_fd),
        BackendTls => is_raw_tls_tunnel_healthy(s.raw_fd),
        None => false,
    };
}

fn is_synthetic_transport_healthy(t: const Transport&, fd: i64, is_h1: bool) -> bool, bool {
    let is_tls_outer = match t {
        Tls _ => true,
        TlsBackend _ => true,
        _ => false,
    };
    // Defense(tls-control-record-idle): Bytes below Transport.Tls/TlsBackend may be
    // post-handshake control records (e.g. NewSessionTicket), not unexpected HTTP/1.1 bytes.
    let reject_unread = is_h1 && !is_tls_outer;
    let mode = if reject_unread {
        VirtualPipeIdleMode.RejectUnread
    } else {
        VirtualPipeIdleMode.AllowUnread
    };
    let is_direct_virt = match t {
        Virtual _ => true,
        _ => false,
    };
    if is_direct_virt {
        return match t {
            Virtual v => virtual_pipe_gen_matches(v.pipe_slot, v.gen) &&
                is_virtual_pipe_healthy(v.pipe_slot, v.is_b_end, mode),
            _ => false,
        }, true;
    }
    if is_virtual_pipe_fd(fd) {
        let ps, is_b, ok_vp = decode_virtual_pipe_fd(fd);
        return ok_vp && is_virtual_pipe_healthy(ps, is_b, mode), true;
    }
    if is_tunnel_fd(fd) {
        return is_tunnel_fd_healthy(fd, reject_unread), true;
    }
    return true, false;
}

inline fn probe_idle_conn_liveness(conn: PooledConnection&) -> bool {
    let is_h1 = conn.protocol == NegotiatedProtocol.Http11;
    let fd = pooled_conn_socket_fd(conn.transport);
    // Defense(synthetic-fd-os-peek): Skip OS recv(MSG_PEEK) on virtual pipes and
    // proxy-tunnel descriptors; validate transport health non-consumingly instead
    // so closed peers are evicted while live tunnels avoid EBADF or handle collisions.
    let synth_alive, is_synth = is_synthetic_transport_healthy(conn.transport, fd, is_h1);
    if is_synth {
        if !synth_alive {
            net_internal::close_pooled_conn_fields(conn);
        }
        return synth_alive;
    }
    guard fd > 0 else { return true; }
    let is_tls_outer = match conn.transport {
        Tls _ => true,
        TlsBackend _ => true,
        _ => false,
    };
    var peek_buf: u8[1] = [0];
    let rc = tcp_recv_peek(fd, peek_buf[..]);
    // Defense(tls-control-record-idle): Unread bytes on TLS sockets may be post-handshake
    // TLS 1.3 NewSessionTicket/KeyUpdate records, not unexpected HTTP/1.1 data.
    if rc == 0 || rc == -1 || (rc > 0 && is_h1 && !is_tls_outer) {
        net_internal::close_pooled_conn_fields(conn);
        return false;
    }
    return true;
}

// OkHttp RealConnection.isHealthy parity: validates whether an idle or active socket
// is still alive, performing non-blocking MSG_PEEK probe when idle exceeds threshold.
fn is_connection_healthy(
    conn:                 PooledConnection&,
    now_ns:               i64,
    do_extensive_checks:  bool = false,
    healthy_threshold_ns: i64  = IDLE_CONNECTION_HEALTHY_NS,
    max_idle_ns:          i64  = DEFAULT_IDLE_CONN_TIMEOUT_NS,
) -> bool {
    if conn.closed || conn.no_new_exchanges || conn.remote_rst {
        if !conn.closed && conn.active_allocations == 0 {
            net_internal::close_pooled_conn_fields(conn);
        }
        return false;
    }

    if conn.source_exhausted {
        conn.no_new_exchanges = true;
        if conn.active_allocations == 0 {
            net_internal::close_pooled_conn_fields(conn);
        }
        return false;
    }

    // Active multiplexed streams on HTTP/2 or QUIC remain healthy while active
    if conn.active_allocations > 0 {
        return true;
    }

    if conn.protocol == NegotiatedProtocol.Http11 && conn.rx_buf.len > 0 {
        net_internal::close_pooled_conn_fields(conn);
        return false;
    }

    let idle_duration_ns = goose_core::ct_max_i64(0, goose_core::sub_sat_i64(now_ns, conn.idle_at_ns));

    if max_idle_ns > 0 && idle_duration_ns > max_idle_ns {
        net_internal::close_pooled_conn_fields(conn);
        return false;
    }

    if do_extensive_checks || idle_duration_ns >= healthy_threshold_ns {
        return probe_idle_conn_liveness(conn);
    }

    return true;
}

// Checks if a candidate host matches an active TLS Subject Alternative Name (SAN).
// Defense(h2-coalesce-and-san): Rejects trailing-dot, IPv4/numeric-TLD, and public-suffix
// wildcards; omitting enables overly broad wildcard matches (RFC 6125 Section 6.4.3).
fn matches_san_pattern(pattern: const u8[:], target_host: const u8[:]) -> bool {
    // RFC 6125 Section 6.4.3: Checking of Wildcard Certificates - SAN DNSName MUST NOT end with trailing dot
    guard pattern.len > 0 && !goose_core::ends_with(pattern, ".") else { return false; }
    var host = target_host;
    if target_host.len > 1 && goose_core::ends_with(target_host, ".") {
        let host_end = target_host.len - 1;
        guard host_end >= 0 && host_end <= target_host.len else { return false; }
        host = target_host[..host_end];
    }
    // RFC 6125 Section 1.7.2: Out of Scope - dNSName MUST NOT match IPv4 or IPv6 literals
    guard !host.contains_byte('*') &&
          !host.contains_byte(0) &&
          !pattern.contains_byte(0) &&
          !host.contains_byte(':') &&
          !host.contains_byte('[') &&
          !host.contains_byte(']') &&
          !net_internal::is_all_numeric_dot_host(host) &&
          !net_internal::has_empty_dns_label(host) &&
          !net_internal::has_empty_dns_label(pattern) else {
        return false;
    }

    if pattern.eq_ascii_fold(host) {
        return true;
    }
    guard pattern.len >= 2 && pattern.starts_with("*.") else {
        return false;
    }
    let suffix = pattern[2..];
    guard !suffix.contains_byte('*') && suffix.contains_byte('.') && !rfc::is_public_suffix(suffix) else {
        return false;
    }
    let label, host_suffix, has_dot = host.split_once_byte('.');
    let _, tld, _ = host.rsplit_once_byte('.');
    let _, is_numeric_tld = core::parse_digits(tld);
    guard has_dot && label.len > 0 && !is_numeric_tld else {
        return false;
    }
    return suffix.eq_ascii_fold(host_suffix);
}

// HTTP/2 IP-based connection coalescing (JobController & AttemptManager parity).
// Reuses an existing HTTP/2 session to domain B if its resolved IP matches domain A,
// its TLS certificate covers domain B, and its partition key, privacy mode, and proxy match.
// Defense(h2-coalesce-and-san): Requires matching origin port and rejects mTLS/custom-CA
// coalescing; omitting enables cross-port or cross-origin TLS session hijacking (RFC 9113 Section
// 9.1.1).
fn can_coalesce_h2_connection(
    conn:               const PooledConnection&,
    target_key:         const PoolKey&,
    target_resolved_ip: const u8[:],
) -> bool, bool {
    // Both must be HTTPS over HTTP/2 on the same authoritative port (RFC 9113 §9.1.1)
    guard conn.protocol == NegotiatedProtocol.Http2 &&
          conn.key.scheme == PoolScheme.Https &&
          target_key.scheme == PoolScheme.Https &&
          conn.key.origin_endpoint.port == target_key.origin_endpoint.port else {
        return false, false;
    }

    // IP addresses must match exactly
    guard conn.resolved_ip.len > 0 &&
          target_resolved_ip.len > 0 &&
          conn.resolved_ip[..].eq_ascii_fold(target_resolved_ip) else {
        return false, false;
    }

    // Never coalesce when mTLS client cert or custom CA trust policy is active (RFC 9113 §9.1.1)
    guard !conn.key.tls_and_dns_policy.has_mtls_or_custom_ca &&
          !target_key.tls_and_dns_policy.has_mtls_or_custom_ca else {
        return false, false;
    }

    // Partition key, proxy chain, TLS policy, credentials, and tenant binding must match 100%
    guard conn.key.partition_key.network_anonymization_key_equals(target_key.partition_key) &&
          conn.key.proxy_chain.proxy_chain_equals(target_key.proxy_chain) &&
          conn.key.tls_and_dns_policy.tls_and_dns_policy_equals(target_key.tls_and_dns_policy) else {
        return false, false;
    }

    // Certificate must be valid and cover the target hostname
    guard conn.cert_valid else { return false, true; }

    let target_host = target_key.origin_endpoint.host[..];
    for &san in conn.san_hosts {
        if matches_san_pattern(san[..], target_host) {
            return true, false;
        }
    }

    // IP matched but certificate or SAN did not cover the new origin
    return false, true;
}

// ---- stream pool and connection group management ------------------------

// Controls whether pool quota and soft-cap checks apply in
// can_allocate_group_socket and register_connection/register_transport.
enum RespectLimits {
    // Enforce per-host, per-group, per-proxy-chain quotas and socket_soft_cap
    // idle eviction.
    Enabled,
    // Bypass group, host, proxy-chain, and soft-cap limits (slot table cap 64
    // and overflow checks still apply).
    Disabled,
}

// State of the HTTPS ALPN probe gate on a ConnectionGroup.
// Prevents a burst of parallel HTTPS dials from opening extra sockets before
// the first TLS handshake reveals whether the origin supports h2.
// Default on ConnectionGroup.probe_gate is Unprobed.
enum ProbeGateState {
    // No ALPN probe is currently active; reset here if the active probe fails.
    Unprobed,
    // Connection probe_conn_id is handshaking ALPN. should_hold_for_alpn_probe
    // returns true while dials_in_progress > 0 and allow_h2 is true.
    Probing { probe_conn_id: i32 },
    // Active probe negotiated Http11 (Http3Quic resets to Unprobed instead).
    ResolvedHttp11,
    // Active probe negotiated Http2; callers may multiplex onto that socket.
    ResolvedHttp2,
}

struct ConnectionGroup {
    key:               PoolKey        = PoolKey { .. },
    key_hash:          u64            = 0,
    active_conns:      i32            = 0,
    idle_conns:        i32            = 0,
    dials_in_progress: i32            = 0,
    probe_gate:        ProbeGateState = ProbeGateState.Unprobed,
    wait_queue:        WantQueue      = WantQueue { .. },
}

struct StreamPool {
    conns:                         PooledConnection[..64]    = [],
    groups:                        ConnectionGroup[..16]     = [],
    group_index:                   core::FlatIndexBucket[64] = [core::FlatIndexBucket { .. }; 64],
    max_sockets_per_group:         i32                       = DEFAULT_MAX_SOCKETS_PER_GROUP,
    max_conns_per_host:            i32                       = 0,
    max_sockets_per_proxy:         i32                       = DEFAULT_MAX_SOCKETS_PER_PROXY_CHAIN,
    socket_soft_cap:               i32                       = DEFAULT_SOCKET_SOFT_CAP_PER_POOL,
    idle_timeout_ns:               i64                       = DEFAULT_IDLE_CONN_TIMEOUT_NS,
    enable_ip_coalescing_h2:       bool                      = true,
    disable_keepalive:             bool                      = false,
    negative_ip_pool_result_count: i64                       = 0,
    next_conn_id:                  i32                       = 1,
}

fn new_stream_pool(
    max_per_group: i32 = DEFAULT_MAX_SOCKETS_PER_GROUP,
    max_per_proxy: i32 = DEFAULT_MAX_SOCKETS_PER_PROXY_CHAIN,
    soft_cap:      i32 = DEFAULT_SOCKET_SOFT_CAP_PER_POOL,
) -> StreamPool {
    return StreamPool {
        max_sockets_per_group: max_per_group,
        max_sockets_per_proxy: max_per_proxy,
        socket_soft_cap:       soft_cap,
        ..
    };
}

// Configures bounded per-host connection cap (clamped to 0..64), keep-alive mode,
// and optional idle timeout in nanoseconds (`idle_timeout_ns < 0` leaves existing value).
fn configure_stream_pool(
    pool:               StreamPool&,
    max_conns_per_host: i32,
    disable_keepalive:  bool,
    idle_timeout_ns:    i64 = -1,
) {
    let clamped = if max_conns_per_host > 0 { min(max_conns_per_host, 64) } else { 0 };
    pool.max_conns_per_host = clamped;
    if clamped > 0 {
        pool.max_sockets_per_group = clamped;
    }
    pool.disable_keepalive = disable_keepalive;
    if idle_timeout_ns >= 0 {
        pool.idle_timeout_ns = idle_timeout_ns;
    }
    if disable_keepalive {
        drain_stream_pool(pool);
    }
}

// Finds an existing connection group by key.
fn find_group_index(pool: const StreamPool&, key: const PoolKey&) -> i32 {
    let kh = pool_key_hash(key);
    let res = core::flat_index_get(pool.group_index[..], kh);
    let slot: i64 = res.slot_idx;
    if res.found && slot >= 0 && slot < pool.groups.len {
        if pool.groups[slot].key.pool_key_equals(key) {
            return res.slot_idx;
        }
    }
    for &grp, idx in pool.groups {
        if grp.key_hash == kh && grp.key.pool_key_equals(key) {
            return idx as i32;
        }
    }
    return -1;
}

// Finds an existing connection group or creates a new one using single-pass GetOrPut.
fn find_or_create_group(pool: StreamPool&, key: const PoolKey&) -> i32 {
    net_internal::native_net_pool_lock();
    defer net_internal::native_net_pool_unlock();
    guard !net_internal::is_pool_key_overflowed(key) else { return -1; }
    let kh = pool_key_hash(key);
    var probe = core::flat_index_get_or_put(pool.group_index[..], kh);
    if probe.found {
        let existing = net_internal::find_group_slot_by_hash(pool, key, kh, probe.slot_idx);
        if existing >= 0 {
            return existing;
        }
    }
    if pool.groups.len >= pool.groups.cap && reclaim_idle_origin_groups(pool) > 0 {
        probe = core::flat_index_get_or_put(pool.group_index[..], kh);
    }
    let grp = ConnectionGroup {
        key:        copy(key),
        key_hash:   kh,
        wait_queue: WantQueue { .. },
        ..
    };
    guard pool.groups.try_push(grp) else { return -1; }
    let new_idx = pool.groups.len - 1;
    if !probe.found && probe.bucket_idx >= 0 {
        let _, _ = core::flat_index_commit_put(pool.group_index[..], probe.bucket_idx, kh, new_idx as u16);
    }
    return new_idx as i32;
}

// Marks a pooled connection as closed, freeing it for slot reclamation.
fn close_pooled_connection(pool: StreamPool&, conn_id: i32) -> bool {
    net_internal::native_net_pool_lock();
    defer net_internal::native_net_pool_unlock();
    for &c in pool.conns {
        if c.conn_id == conn_id && !c.closed {
            net_internal::group_record_closed(pool, c.key, c.active_allocations > 0);
            close_pooled_conn_fields_locked(c);
            c.active_allocations = 0;
            return true;
        }
    }
    return false;
}

// Verifies per-group (`max_sockets_per_group`) and per-proxy (`max_sockets_per_proxy`) limits,
// evicting idle sockets in the group or proxy chain before rejecting saturated active groups.
fn can_allocate_group_socket(
    pool:           StreamPool&,
    key:            const PoolKey&,
    respect_limits: RespectLimits = RespectLimits.Enabled,
) -> bool {
    net_internal::native_net_pool_lock();
    defer net_internal::native_net_pool_unlock();
    guard !net_internal::is_pool_key_overflowed(key) else { return false; }
    guard respect_limits == RespectLimits.Enabled else { return true; }
    guard net_internal::enforce_host_socket_quota(pool, key) else { return false; }
    guard net_internal::enforce_group_socket_quota(pool, key) else { return false; }
    return net_internal::enforce_proxy_chain_socket_quota(pool, key);
}

// Closes and evicts all connections from the stream pool, resetting buffers.
fn drain_stream_pool(pool: StreamPool&) {
    net_internal::native_net_pool_lock();
    defer net_internal::native_net_pool_unlock();
    for i in pool.conns.len {
        guard i >= 0 && i < pool.conns.len else { break; }
        let c .= pool.conns[i];
        if !c.closed {
            net_internal::group_record_closed(pool, c.key, c.active_allocations > 0);
            close_pooled_conn_fields_locked(c);
            c.active_allocations = 0;
        }
    }
}

// OkHttp RealRoutePlanner priority rule: always prefer reusing an already-bound
// or pooled healthy connection over launching delayed/new connection plans.
fn acquire_pooled_connection(
    pool:                StreamPool&,
    key:                 const PoolKey&,
    target_resolved_ip:  const u8[:],
    now_ns:              i64,
    do_extensive_checks: bool = false,
) -> i32, bool {
    net_internal::native_net_pool_lock();
    defer net_internal::native_net_pool_unlock();
    guard !pool.disable_keepalive && !net_internal::is_pool_key_overflowed(key) else { return -1, false; }
    // 1. Direct pool match for exact key
    for i in pool.conns.len {
        guard i >= 0 && i < pool.conns.len else { break; }
        let cid, ok = net_internal::try_acquire_direct_conn(pool, pool.conns[i], key, now_ns, do_extensive_checks);
        if ok {
            return cid, true;
        }
    }

    // 2. HTTP/2 IP coalescing match across origins
    if pool.enable_ip_coalescing_h2 && key.scheme == PoolScheme.Https && target_resolved_ip.len > 0 {
        for i in pool.conns.len {
            guard i >= 0 && i < pool.conns.len else { break; }
            let cid, ok = net_internal::try_acquire_coalesced_conn(
                pool, pool.conns[i], key, target_resolved_ip, now_ns, do_extensive_checks,
            );
            if ok {
                return cid, true;
            }
        }
    }

    return -1, false;
}

// Inserts a newly dialed connection into the pool after quota and soft-cap checks.
// Reclaims closed or evicted slots when pool reaches capacity, preventing starvation (RFC 9110 §9.3.1).
inline fn alloc_next_conn_id(pool: StreamPool&) -> i32 {
    if pool.next_conn_id > 0 && pool.next_conn_id < 0x7FFFFFFF {
        let cid = pool.next_conn_id;
        pool.next_conn_id += 1;
        return cid;
    }
    var cand: i32 = 1;
    while cand > 0 {
        if find_connection_index(pool, cand) < 0 {
            pool.next_conn_id = if cand < 0x7FFFFFFF { cand + 1 } else { 1 };
            return cand;
        }
        cand = if cand < 0x7FFFFFFF { cand + 1 } else { -1 };
    }
    return -1;
}

inline fn install_new_pooled_conn(
    pool:        StreamPool&,
    key:         const PoolKey&,
    slot_idx:    i32,
    grp_idx:     i32,
    proto:       NegotiatedProtocol,
    resolved_ip: const u8[:],
    max_streams: i32,
    now_ns:      i64,
) -> i32 {
    let cid = alloc_next_conn_id(pool);
    guard cid > 0 else { return -1; }
    var conn = PooledConnection {
        conn_id:                cid,
        key:                    copy(key),
        protocol:               proto,
        max_concurrent_streams: max_streams,
        active_allocations:     1,
        idle_at_ns:             0,
        created_at_ns:          now_ns,
        use_count:              1,
        cert_valid:             key.tls_and_dns_policy.cert_valid,
        ..
    };
    guard conn.resolved_ip.try_append(resolved_ip) else { return -1; }
    if slot_idx >= 0 && slot_idx < pool.conns.len {
        release_hpack_slot_locked(pool.conns[slot_idx]);
        pool.conns[slot_idx] = conn;
    } else {
        guard pool.conns.try_push(conn) else { return -1; }
    }
    let g_idx: i64 = grp_idx;
    guard g_idx >= 0 && g_idx < pool.groups.len else { return -1; }
    pool.groups[g_idx].active_conns = goose_core::add_sat_i64(pool.groups[g_idx].active_conns, 1) as i32;
    return cid;
}

fn register_connection_locked(
    pool:           StreamPool&,
    key:            const PoolKey&,
    proto:          NegotiatedProtocol,
    resolved_ip:    const u8[:],
    max_streams:    i32,
    now_ns:         i64,
    respect_limits: RespectLimits = RespectLimits.Enabled,
) -> i32 {
    guard resolved_ip.len <= 64 && !net_internal::is_pool_key_overflowed(key) else { return -1; }
    guard can_allocate_group_socket(pool, key, respect_limits) else { return -1; }
    guard net_internal::ensure_group_table_capacity(pool, key, now_ns) else { return -1; }
    if respect_limits == RespectLimits.Enabled && pool.conns.len >= pool.socket_soft_cap {
        let _ = net_internal::evict_oldest_idle_connection(pool, now_ns);
    }

    let slot_idx = net_internal::acquire_connection_slot(pool, now_ns);
    guard slot_idx != -2 else { return -1; }

    let grp_idx = pool.find_or_create_group(key);
    guard grp_idx >= 0 && grp_idx < pool.groups.len else { return -1; }

    return install_new_pooled_conn(pool, key, slot_idx, grp_idx, proto, resolved_ip, max_streams, now_ns);
}

// Metadata-only registration overload (does not attach a Transport; leaves
// conn.transport as Transport.Disconnected). Call the Transport& overload (or
// register_transport) when transferring ownership of a live socket/TLS channel.
// Defense(pool-slot-reclaim): Reclaims closed or idle slots at pool cap 64 and returns -1 when
// all slots are active to prevent starvation.
fn register_connection(
    pool:           StreamPool&,
    key:            const PoolKey&,
    proto:          NegotiatedProtocol,
    resolved_ip:    const u8[:],
    max_streams:    i32,
    now_ns:         i64,
    respect_limits: RespectLimits = RespectLimits.Enabled,
) -> i32 {
    net_internal::native_net_pool_lock();
    defer net_internal::native_net_pool_unlock();
    return register_connection_locked(pool, key, proto, resolved_ip, max_streams, now_ns, respect_limits);
}

// Finds the index of an active pooled connection by ID.
fn find_connection_index(pool: const StreamPool&, conn_id: i32) -> i32 {
    for &c, idx in pool.conns {
        if c.conn_id == conn_id && !c.closed {
            return idx as i32;
        }
    }
    return -1;
}

// Registers a newly established transport into the pool, transferring ownership from `t`.
// `t` is unconditionally transitioned to `Transport.Disconnected` (either moved into the pool
// slot or closed on registration failure), preventing double-close of OS FDs and TLS slots.
fn register_transport(
    pool:           StreamPool&,
    key:            const PoolKey&,
    proto:          NegotiatedProtocol,
    t:              Transport&,
    resolved_ip:    const u8[:],
    max_streams:    i32,
    now_ns:         i64,
    respect_limits: RespectLimits = RespectLimits.Enabled,
) -> i32 {
    net_internal::native_net_pool_lock();
    defer net_internal::native_net_pool_unlock();
    let cid = register_connection_locked(pool, key, proto, resolved_ip, max_streams, now_ns, respect_limits);
    let idx = if cid > 0 { pool.find_connection_index(cid) } else { -1 };
    if idx >= 0 && idx < pool.conns.len {
        let conn .= pool.conns[idx];
        conn.transport = t;
        t = Transport.Disconnected;
        if conn.cert_valid {
            match conn.transport {
                Tls tl => tls::copy_slot_san_hosts(tl.cipher_slot, conn.san_hosts),
                _ => {},
            };
        }
        return cid;
    }
    t.close();
    return cid;
}

// Registers a newly established transport into the pool and transitions `t` to `Transport.Disconnected`.
fn register_connection(
    pool:           StreamPool&,
    key:            const PoolKey&,
    proto:          NegotiatedProtocol,
    t:              Transport&,
    resolved_ip:    const u8[:],
    max_streams:    i32,
    now_ns:         i64,
    respect_limits: RespectLimits = RespectLimits.Enabled,
) -> i32 {
    return register_transport(pool, key, proto, t, resolved_ip, max_streams, now_ns, respect_limits);
}

// Enqueues a waiter into the ConnectionGroup's `WantQueue` when per-group socket limits are reached.
fn enqueue_group_waiter(pool: StreamPool&, key: const PoolKey&, req_id: u64) -> bool {
    net_internal::native_net_pool_lock();
    defer net_internal::native_net_pool_unlock();
    let grp_idx = pool.find_or_create_group(key);
    guard grp_idx >= 0 && grp_idx < pool.groups.len else { return false; }
    let w = WantConn {
        req_id:           req_id,
        ready:            false,
        cancelled:        false,
        assigned_conn_id: -1,
        reused:           false,
        err_code:         0,
    };
    return pool.groups[grp_idx].wait_queue.push_want(w);
}

// Releases an active allocation back to the pool, or immediately hands the connection off
// to the next queued `WantConn` waiter in the group if one is pending.
fn release_connection_or_handoff(
    pool:       StreamPool&,
    conn_id:    i32,
    now_ns:     i64,
    out_waiter: WantConn&,
) -> bool, bool {
    net_internal::native_net_pool_lock();
    defer net_internal::native_net_pool_unlock();
    for &c in pool.conns {
        if c.conn_id == conn_id && !c.closed {
            guard c.active_allocations > 0 else { return false, false; }
            out_waiter = WantConn { .. };
            if net_internal::try_handoff_to_group_waiter(pool, c, out_waiter) {
                return true, true;
            }
            c.active_allocations -= 1;
            if c.active_allocations == 0 {
                net_internal::finalize_idle_or_draining_conn(pool, c, now_ns);
            }
            return true, false;
        }
    }
    return false, false;
}

// Releases an active allocation back to the pool, transitioning to idle when count reaches 0.
// Does not pop queued `WantConn` waiters; use `release_connection_or_handoff` to hand off to waiters.
fn release_connection(pool: StreamPool&, conn_id: i32, now_ns: i64) -> bool {
    net_internal::native_net_pool_lock();
    defer net_internal::native_net_pool_unlock();
    for &c in pool.conns {
        if c.conn_id == conn_id && !c.closed {
            guard c.active_allocations > 0 else { return false; }
            c.active_allocations -= 1;
            if c.active_allocations == 0 {
                net_internal::finalize_idle_or_draining_conn(pool, c, now_ns);
            }
            return true;
        }
    }
    return false;
}

// ---- HTTPS ALPN Probe Gate & Connection Lifecycle Guards -------------------

// Evaluates whether a new parallel dial to an HTTPS origin should wait in `WantQueue`
// until the first TLS + ALPN handshake resolves `h2` vs `http/1.1`.
fn should_hold_for_alpn_probe(
    scheme:            PoolScheme,
    allow_h2:          bool,
    gate:              ProbeGateState,
    dials_in_progress: i32,
) -> bool {
    guard allow_h2 && is_cryptographic_scheme(scheme) else { return false; }
    return match gate {
        Probing _ => dials_in_progress > 0,
        _ => false,
    };
}

// Updates ProbeGateState when conn_id matches the active Probing slot; calls
// for other conn_ids or non-Probing states are ignored. Failed probes reset to
// Unprobed; succeeded probes set ResolvedHttp2 for Http2, ResolvedHttp11 for
// Http11, and reset to Unprobed for Http3Quic (outside TCP ALPN probing).
fn settle_alpn_probe(
    gate:       ProbeGateState&,
    conn_id:    i32,
    succeeded:  bool,
    negotiated: NegotiatedProtocol,
) {
    let is_current_probe = match gate {
        Probing p => p.probe_conn_id == conn_id,
        _ => false,
    };
    guard is_current_probe else { return; }
    if !succeeded {
        gate = ProbeGateState.Unprobed;
        return;
    }
    gate = match negotiated {
        Http2 => ProbeGateState.ResolvedHttp2,
        Http11 => ProbeGateState.ResolvedHttp11,
        Http3Quic => ProbeGateState.Unprobed,
    };
}

struct ConnLifecyclePolicy {
    max_requests_per_conn: i64 = 0,
    max_conn_ttl_ns:       i64 = 0,
    max_pipelining:        i32 = 1,
}

// Safety class of an HTTP/1.1 request checked by can_dispatch_on_h1_conn
// (RFC 9112 Section 9.3.2). When active_allocations == 0 any class may start;
// when pipelining (0 < active_allocations < max_pipelining), only
// SafeIdempotent is permitted.
enum H1RequestSafety {
    // Idempotent request (such as GET/HEAD) safe to pipeline on a busy H1 socket.
    SafeIdempotent,
    // Non-idempotent request (such as POST) that must not be pipelined behind
    // an active HTTP/1.1 exchange.
    NonIdempotent,
    // Protocol upgrade or CONNECT tunnel request that takes over the socket.
    UpgradeOrConnect,
    // Request carrying a body that cannot be rewound if the peer closes early.
    StreamingUnrewindableBody,
}

// RFC 9112 Section 9.3.2: Pipelining - only idempotent requests may be pipelined over HTTP/1.1.
fn can_dispatch_on_h1_conn(
    active_allocations: i32,
    policy:             const ConnLifecyclePolicy&,
    safety:             H1RequestSafety,
) -> bool {
    let limit = max(policy.max_pipelining, 1);
    guard active_allocations < limit else { return false; }
    if active_allocations <= 0 {
        return true;
    }
    return safety == H1RequestSafety.SafeIdempotent;
}

// Evaluates whether a connection reached its request cap or age ceiling and should retire.
fn should_retire_connection(
    use_count:     i64,
    created_at_ns: i64,
    now_ns:        i64,
    policy:        const ConnLifecyclePolicy&,
) -> bool {
    if policy.max_requests_per_conn > 0 && use_count >= policy.max_requests_per_conn {
        return true;
    }
    if policy.max_conn_ttl_ns > 0 {
        let age_ns = goose_core::sub_sat_i64(now_ns, created_at_ns);
        if age_ns >= policy.max_conn_ttl_ns {
            return true;
        }
    }
    return false;
}

// Evicts unused ConnectionGroup entries (zero active/idle/dialing sockets and empty WantQueue)
// so multi-origin dispatchers do not exhaust the fixed group table ceiling.
fn reclaim_idle_origin_groups(pool: StreamPool&) -> i32 {
    net_internal::native_net_pool_lock();
    defer net_internal::native_net_pool_unlock();
    var kept:      ConnectionGroup[..16] = [];
    var reclaimed: i64                   = 0;
    for &grp in pool.groups {
        if net_internal::is_origin_group_unused(grp) {
            reclaimed += 1;
        } else {
            let _ = kept.try_push(copy(grp));
        }
    }
    if reclaimed > 0 {
        pool.groups = kept;
        core::flat_index_clear(pool.group_index[..]);
        for &g, gi in pool.groups {
            let gp = core::flat_index_get_or_put(pool.group_index[..], g.key_hash);
            if !gp.found && gp.bucket_idx >= 0 {
                let _, _ = core::flat_index_commit_put(pool.group_index[..], gp.bucket_idx, g.key_hash, gi as u16);
            }
        }
    }
    return reclaimed as i32;
}

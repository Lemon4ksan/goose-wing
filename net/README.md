# `net`

Package `net` (`namespace wing_net;`, alias locally with
`namespace net = wing_net;` if desired) provides TCP and UDP sockets, event
multiplexers (`Poller`, `EventLoop`, `Host`), unified `Transport` handles,
connection pooling, Happy Eyeballs v3 racing, forward proxy handshakes (HTTP
CONNECT, SOCKS4/5, MASQUE), HAProxy PROXY protocol framing, retry and
circuit-breaker controls, and single-seed Deterministic Simulation Testing
(DST).

Hot-path parsers and wire encoders avoid heap allocation by operating on
stack-bounded buffers (`u8[..N]`) and byte slices (`const u8[:]`). Native C
shims and internal wire/loop mechanics live in `namespace net_internal;` across
`net/internal.goose`, `net/tunnel_internal.goose`, `net/pool_internal.goose`,
`net/poller_internal.goose`, `net/io_host_internal.goose`,
`net/io_host_loop_internal.goose`, `net/proxy_protocol_internal.goose`,
`net/wasm_loopback_internal.goose`, `net/dst_internal.goose`, and `net/driver/`.
WASM loopback rings and non-Linux UDP batch fallbacks execute in pure Goose.

## Quick start

```goose
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";
import wing;

namespace net = wing_net;

let fd = net::tcp_connect("93.184.216.34", 80, 5000);
guard fd > 0 else { return; }
defer net::tcp_close(fd);

let req = "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";
let _ = net::tcp_send(fd, req);

var buf: u8[..4096] = [];
let n = net::tcp_recv(fd, buf, 4096, 5000);
print("read bytes: ", n, "\n");
```

## Task recipes

### DNS-rebinding-safe resolve-then-connect

Standard `tcp_connect(host, port)` resolves DNS inside the connect call, which
leaves a TOCTOU window if an attacker rebinds DNS between SSRF validation and
`connect(2)`. Use `tcp_connect_resolved` to resolve once, validate every
returned IP fail-closed inside the trailing block, and dial strictly by numeric
IP literal (`tcp_connect_ip`). Pass the original hostname explicitly as TLS SNI.

```goose
var connected_ip: u8[..64] = [];
let fd = net::tcp_connect_resolved(
    "api.example.com", 443, connected_ip, 5000, net::IpFamily.Auto,
) { ip, allowed =>
    allowed = !security::is_private_or_reserved_ip(ip);
};
guard fd > 0 else { return; }
defer net::tcp_close(fd);
```

When you manage IP selection manually (for example with Happy Eyeballs or custom
pinning), call `resolve_host_ips` followed by `tcp_connect_ip`:

```goose
var ips: u8[..64][..16] = [];
guard net::resolve_host_ips("api.example.com", ips, net::IpFamily.Ipv4Only) else {
    return;
}
let fd = net::tcp_connect_ip(ips[0][..], 443, 5000, net::IpFamily.Ipv4Only);
```

### TCP/UDP sockets and options

Listen on a local TCP port, tune socket latency flags, or batch up to 32 UDP
datagrams through `sendmmsg`/`recvmmsg` via `UdpBatchQueue`:

```goose
let lst = net::tcp_listen("127.0.0.1", 0, 128);
guard lst > 0 else { return; }
defer net::tcp_close(lst);

let port = net::tcp_getsockname_port(lst);
let _ = net::tcp_set_nodelay(lst, true);
let _ = net::tcp_set_keepalive(lst, 30, 10, 3);
```

For non-blocking outbound sockets with corking and FIFO backpressure draining,
pair `core::CorkBuffer` with `net::BackPressure` and call `async_socket_write`,
`async_socket_uncork`, and `async_socket_drain`. For batched UDP:

```goose
var q = net::UdpBatchQueue { .. };
let dgram, ok = net::build_udp_datagram("ping", 0x7F000001, 9000);
if ok {
    let _, _ = net::enqueue_udp_datagram(q, udp_fd as i32, dgram);
    let _, _ = net::batch_send_messages(q, udp_fd as i32);
}
```

### Unified `Transport`, `Poller`, and `Host`

Wrap TCP, Unix domain, TLS, UDP, or in-memory virtual pipe descriptors behind
`Transport` for closed-polymorphism `send`, `recv_slice`, and idempotent
`close`:

```goose
var a, b, ok = net::open_virtual_pipe_pair();
guard ok else { return; }
defer a.close();
defer b.close();

let _ = a.send("hello");
var rx: u8[64] = [0; 64];
let n = b.recv_slice(rx[..], 1000);
```

Multiplex live sockets and coarse timers with `Poller` (Linux `io_uring` or
`epoll`, macOS/BSD `kqueue`, Windows `WSAPoll`/`RIO`):

```goose
var poller = net::new_poller(net_internal::auto_transport_driver_config());
defer poller.close_poller();
let _ = poller.enable_os_multiplexing();
let _ = poller.register_socket(fd as i32, 1, core::PollInterest.ReadWrite);

var events: core::PollReadyEvent[..64] = [];
let ready = poller.poll_events(100, now_ns, events);
```

For push-completion drivers implementing `core::on_link_event`, use `Host`
(`new_host`, `link_listen`, `link_connect`, `link_send`, `link_poll_dispatch`).

### Connection pool and Happy Eyeballs

Partition client connections across a 5-dimensional `PoolKey` (scheme, origin,
proxy chain, `NetworkAnonymizationKey`, and `TlsAndDnsPolicy`) and reuse idle or
HTTP/2-coalesced sockets in `StreamPool`:

```goose
var pool = net::new_stream_pool();
net::configure_stream_pool(pool, 6, false, 90000000000);

let key = net::new_pool_key(
    net::PoolScheme.Https,
    "api.example.com",
    443,
    net::new_direct_proxy_chain(),
    net::new_network_anonymization_key("https://example.com"),
    net::TlsAndDnsPolicy { .. },
);
let conn_id, hit = net::acquire_pooled_connection(pool, key, "93.184.216.34", now_ns);
```

For dual-stack and HTTP/3 racing (RFC 8305 + RFC 9460), feed AAAA/A responses
into `DnsRaceTask`, order candidates with `interleave_candidates_he` and
`interleave_protocols_hev3`, and pace attempts with `AttemptManager`.

### HTTP CONNECT, SOCKS5, PROXY protocol, and MASQUE

Upgrade a connected proxy socket through HTTP CONNECT (RFC 9110) or SOCKS5 (RFC
1928/1929):

```goose
let err_hc = net::http_connect_client_handshake(
    proxy_fd, "api.example.com", 443, "", "goose-wing/1.0", 5000,
);
let err_s5 = net::socks5_client_handshake(
    socks_fd, net::ProxyScheme.Socks5h, "api.example.com", 443, "", "", 5000,
);
```

Strip leading HAProxy PROXY v1 or v2 headers on server ingress with zero-copy
payload slicing:

```goose
var hdr = net::ProxyHeader { .. };
let payload, has_proxy = net::detect_and_strip_proxy_header(wire, hdr);
```

Open a MASQUE `connect-udp` (RFC 9298) or `connect-ip` (RFC 9484) tunnel session
and exchange capsules or QUIC datagrams:

```goose
var tun = net::new_connect_udp_tunnel("https://proxy.example.com:443", "1.1.1.1", 53, 4);
var headers = http::HeaderMap { .. };
var path: u8[..256] = [];
net::build_masque_connect_request(tun, headers, path);
```

### Deterministic simulation testing (DST)

Run reproducible, wall-clock-free TCP, UDP, and timer fault injection under a
single PRNG seed with `DstWorld`:

```goose
var world = net::DstWorld { .. };
net::dst_init(world, 0xC0FFEE_2026, 1700000000000000000);
defer net::dst_shutdown(world);

let cli, _ = net::dst_add_endpoint(world, 0x0A000001, 41000);
let srv, _ = net::dst_add_endpoint(world, 0x0A000002, 443);
let cfg = net::dst_fault_profile(net::DstFaultProfile.FragmentedTcp);
let link, _ = net::dst_open_tcp_link(world, cli, srv, cfg);

let _, _ = net::dst_tcp_send(world, link, net::DstDir.AToB, "GET / HTTP/1.1\r\n\r\n");
let _ = net::dst_run_until(world, world.now_ns + 500000000);
```

## Public API reference

### TCP sockets, DNS-pinning, and async corking (`net/tcp.goose`)

Blocking and non-blocking TCP/Unix sockets, resolve-then-connect IP pinning,
socket tuning options, kernel splice, and FIFO backpressure corking.

```goose
enum IpFamily { Auto, Ipv4Only, Ipv6Only }
struct TcpConnectOptions { .. }
struct BackPressure { .. }
struct FreeSlotStack { .. }
struct BackpressureSlot { .. }

fn tcp_init() -> bool
fn tcp_cleanup()
fn tcp_listen(host: const u8[:], port: u16 = 0, backlog: i32 = 128) -> i64
fn tcp_listen_unix(path: const u8[:], backlog: i32 = 128) -> i64
fn tcp_listen_dual(host: const u8[:], port: u16, backlog: i32 = 512, flags: i32 = 0) -> i64
fn tcp_accept(listener_fd: i64, timeout_ms: u32 = 0) -> i64
fn tcp_accept_nonblocking(listener_fd: i64) -> i64
fn tcp_getsockname_port(fd: i64) -> u16
fn tcp_get_peer_ip(fd: i64, out_ip: u8[..64]&)
fn tcp_connect(host: const u8[:], port: u16, timeout_ms: u32 = 5000) -> i64
fn tcp_connect_ex(host: const u8[:], port: u16, timeout_ms: u32 = 5000, ip_family: IpFamily = IpFamily.Auto, local_bind_addr: const u8[:] = "") -> i64
fn resolve_host_ips(host: const u8[:], out_ips: u8[..64][..16]&, ip_family: IpFamily = IpFamily.Auto) -> bool
fn tcp_connect_ip(ip: const u8[:], port: u16, timeout_ms: u32 = 5000, ip_family: IpFamily = IpFamily.Auto, local_bind_addr: const u8[:] = "") -> i64
fn tcp_connect_resolved<F: fn(const u8[:], bool&)>(host: const u8[:], port: u16, out_connected_ip: u8[..64]&, timeout_ms: u32 = 5000, ip_family: IpFamily = IpFamily.Auto, local_bind_addr: const u8[:] = "") -> i64
fn tcp_connect_with_options(opts: const TcpConnectOptions&, out_state: i32&, out_err: i32&) -> i64
fn tcp_connect_unix(path: const u8[:]) -> i64
fn tcp_connect_begin(host: const u8[:], port: u16, out_state: i32&) -> i64
fn tcp_connect_poll(fd: i64) -> i32
fn tcp_send(fd: i64, data: const u8[:]) -> i32
fn tcp_send2(fd: i64, hdr: const u8[:], payload: const u8[:]) -> i32
fn tcp_sendv(fd: i64, arr: core::IoVecArray&) -> i32
fn tcp_recv<B>(fd: i64, out: B&, max_len: i32 = 4096, timeout_ms: u32 = 5000) -> i32
fn tcp_recv_slice(fd: i64, dst: u8[:], timeout_ms: u32 = 5000) -> i32
fn tcp_recv_pipe(fd: i64, pipe: core::PipeBuffer&, min_span: i64 = 4096, timeout_ms: u32 = 5000) -> i32
fn tcp_close(fd: i64)
fn tcp_abort(fd: i64) -> bool
fn tcp_shutdown(fd: i64, how: i32 = SHUT_WR) -> bool
fn tcp_set_nodelay(fd: i64, enable: bool = true) -> bool
fn tcp_set_cork(fd: i64, enable: bool = true) -> bool
fn tcp_set_quickack(fd: i64, enable: bool = true) -> bool
fn tcp_set_keepalive(fd: i64, idle_sec: i32 = 1, intvl_sec: i32 = 11, cnt: i32 = 3) -> bool
fn tcp_set_fastopen(fd: i64, qlen: i32 = TCP_FASTOPEN_DEFAULT_QLEN) -> bool
fn tcp_send_fastopen(fd: i64, data: const u8[:]) -> i32
fn tcp_set_tos(fd: i64, tos: u8) -> bool
fn tcp_set_ecn(fd: i64, codepoint: u8) -> bool
fn tcp_set_ttl(sock_fd: i64, ttl: i32, is_ipv6: bool = false) -> bool
fn tcp_set_mss(sock_fd: i64, mss: i32) -> bool
fn tcp_set_rcvbuf(sock_fd: i64, bytes: i32) -> bool
fn async_socket_write(fd: i64, cork: core::CorkBuffer&, bp: BackPressure&, data: const u8[:], optionally: bool = false) -> i32, bool
fn async_socket_uncork(fd: i64, cork: core::CorkBuffer&, bp: BackPressure&) -> i32, bool
fn async_socket_drain(fd: i64, bp: BackPressure&) -> i32, bool
fn async_socket_shutdown(fd: i64, bp: BackPressure&, cork: core::CorkBuffer&) -> bool, bool
```

### Unified `Transport` and batched UDP (`net/transport.goose`, `net/udp.goose`)

Closed-polymorphism I/O across TCP, Unix, TLS, UDP, mock, virtual pipe, and
layered tunnel descriptors, plus 32-packet `sendmmsg`/`recvmmsg` batching.

```goose
enum Transport { Disconnected, Tcp, Unix, Tls, TlsBackend, Udp, Mock, Virtual }
struct TcpDialer { default_timeout_ms: u32 = 5000 }
struct UdpDatagram { .. }
struct UdpBatchQueue { .. }

fn is_connected(t: Transport) -> bool
fn send(t: Transport, data: const u8[:]) -> i32
fn recv_slice(t: Transport, dst: u8[:], timeout_ms: u32 = 5000) -> i32
fn close(t: Transport&)
fn dial_endpoint(d: const TcpDialer&, target: core::DialTarget) -> i64
fn open_virtual_pipe_pair() -> Transport, Transport, bool
fn alloc_tunnel_fd(outer: Transport&) -> i64, bool
fn http_connect_transport_handshake(t: Transport, target_host: const u8[:], target_port: u16, proxy_auth: const u8[:], user_agent: const u8[:], timeout_ms: u32 = 5000) -> ConnectTunnelError
fn udp_bind(host: const u8[:], port: u16 = 0) -> i64
fn udp_recvfrom(sock_fd: i64, buf: u8[:], timeout_ms: u32, peer_ip4: u32&, peer_port: u16&) -> i32
fn build_udp_datagram(data: const u8[:], peer_ip4: u32, peer_port: u16, gso_size: u16 = 0) -> UdpDatagram, bool
fn enqueue_udp_datagram(queue: UdpBatchQueue&, fd: i32, dgram: const UdpDatagram&) -> i32, bool
fn batch_send_messages(queue: UdpBatchQueue&, fd: i32) -> i32, bool
fn batch_recv_messages(queue: UdpBatchQueue&, fd: i32) -> i32, bool
```

### Multiplexers, event loop, push host, and accelerators (`net/poller.goose`, `net/event_loop.goose`, `net/io_host.goose`, `net/accel.goose`)

Readiness polling (`Poller`, `UringPoller`, `EventLoop`), completion-based
`Host` link dispatch, and kernel I/O accelerator setup (`io_uring`, RIO,
`kqueue`, `epoll`).

```goose
struct Poller { .. }
struct UringPoller { .. }
struct EventLoop { .. }
struct Host { .. }
enum ReactorAccelMode { Auto, IoUring, Rio, Kqueue, PollFallback }
struct ReactorAccelRuntime { .. }

fn new_poller(driver_cfg: const net_internal::TransportDriverConfig&) -> Poller
fn enable_os_multiplexing(p: Poller&) -> bool
fn close_poller(p: Poller&)
fn register_socket(p: Poller&, fd: i32, tag: u64, interest: core::PollInterest, trigger: core::PollTrigger = core::PollTrigger.Level) -> bool
fn modify_socket(p: Poller&, fd: i32, tag: u64, interest: core::PollInterest, trigger: core::PollTrigger = core::PollTrigger.Level) -> bool
fn deregister_socket(p: Poller&, fd: i32) -> bool
fn add_timer(p: Poller&, timer_id: u64, delay_ms: u64, tag: u64, periodic: bool = false, now_ns: u64 = 0) -> bool
fn cancel_timer(p: Poller&, timer_id: u64) -> bool
fn wake_tag(p: Poller&, tag: u64) -> bool
fn poll_events(p: Poller&, timeout_ms: i64, now_ns: u64, out_events: core::PollReadyEvent[..64]&) -> i32
fn new_event_loop(driver_cfg: const net_internal::TransportDriverConfig&) -> EventLoop
fn close_event_loop(ev_loop: EventLoop&)
fn new_host(driver_cfg: const net_internal::TransportDriverConfig&) -> Host
fn close_host(host: Host&)
fn link_listen(host: Host&, addr: core::ConnectAddr, owner: u16, tag: u64, backlog: i32) -> core::IoLink, core::IoError
fn link_connect(host: Host&, addr: core::ConnectAddr, owner: u16, tag: u64) -> core::IoLink, core::ConnectStatus
fn open_virtual_pair(host: Host&, owner_a: u16, owner_b: u16, tag_a: u64 = 0, tag_b: u64 = 0) -> core::IoLink, core::IoLink, bool
fn link_send(host: Host&, link: core::IoLink, data: const u8[:]) -> i32, core::IoError
fn link_close(host: Host&, link: core::IoLink) -> bool
fn link_poll_dispatch<D>(host: Host&, driver: D&, timeout_ms: i64, now_ns: u64) -> i32
fn listen_accelerated_tcp(host: const u8[:], port: u16, accel_mode: ReactorAccelMode, backlog: i32 = 128) -> i64
fn reactor_init_accel(accel: ReactorAccelRuntime&, requested: ReactorAccelMode, listener_fd: i64) -> bool
fn reactor_close_accel(accel: ReactorAccelRuntime&)
```

### Connection pools, isolation keys, Happy Eyeballs, and retry (`net/pool.goose`, `net/upstream_pool.goose`, `net/isolation.goose`, `net/happy_eyeballs.goose`, `net/retry.goose`)

Partitioned client and reverse-proxy keep-alive pools with HTTP/2 IP coalescing,
RFC 8305/9460 endpoint racing, jittered backoff, retry budgets, and per-host
circuit breakers.

```goose
enum PoolScheme { Http, Https, Ws, Wss, H2c }
struct OriginEndpoint { .. }
struct PoolKey { .. }
struct StreamPool { .. }
struct UpstreamPool { .. }
struct NetworkIsolationKey { .. }
struct NetworkAnonymizationKey { .. }
struct DnsCandidate { .. }
struct DnsRaceTask { .. }
struct AttemptManager { .. }
struct BackoffConfig { .. }
struct AdaptiveRetryBudget { .. }
struct HostCircuitBreaker { .. }

fn new_origin_endpoint(host_str: const u8[:], port_num: u16) -> OriginEndpoint
fn new_pool_key(scheme_val: PoolScheme, host_str: const u8[:], port_num: u16, proxy_val: ProxyChain, partition_val: NetworkAnonymizationKey, policy_val: TlsAndDnsPolicy) -> PoolKey
fn new_stream_pool(max_per_group: i32 = DEFAULT_MAX_SOCKETS_PER_GROUP, max_per_proxy: i32 = DEFAULT_MAX_SOCKETS_PER_PROXY_CHAIN, soft_cap: i32 = DEFAULT_SOCKET_SOFT_CAP_PER_POOL) -> StreamPool
fn configure_stream_pool(pool: StreamPool&, max_conns_per_host: i32, disable_keepalive: bool, idle_timeout_ns: i64 = -1)
fn acquire_pooled_connection(pool: StreamPool&, key: const PoolKey&, target_resolved_ip: const u8[:], now_ns: i64, do_extensive_checks: bool = false) -> i32, bool
fn register_connection(pool: StreamPool&, key: const PoolKey&, proto: NegotiatedProtocol, t: Transport&, resolved_ip: const u8[:], max_streams: i32, now_ns: i64, respect_limits: RespectLimits = RespectLimits.Enabled) -> i32
fn release_connection(pool: StreamPool&, conn_id: i32, now_ns: i64) -> bool
fn acquire_upstream_conn(pool: UpstreamPool&, endpoint: const OriginEndpoint&, tls_fingerprint: u64, nik: u64) -> i64, bool
fn release_upstream_conn(pool: UpstreamPool&, fd: i64, events: u32 = 0) -> bool
fn new_network_isolation_key(top_level: const u8[:], frame: const u8[:]) -> NetworkIsolationKey
fn new_network_anonymization_key(top_site: const u8[:], cross_site: bool = false, nonce_val: u64 = 0, partition_id: u32 = 0, worker_id: u32 = 0) -> NetworkAnonymizationKey
fn new_dns_race_task(target_port: u16 = 443) -> DnsRaceTask
fn interleave_candidates_he(ipv6_list: const DnsCandidate[:], ipv4_list: const DnsCandidate[:], out: DnsCandidate[..32]&, first_family_count: i32 = rfc::HE_FIRST_ADDRESS_FAMILY_COUNT)
fn interleave_protocols_hev3(candidates: const DnsCandidate[:], out: DnsCandidate[..32]&) -> bool
fn new_attempt_manager(cad_ms: i64 = rfc::HE_DEFAULT_CAD_MS) -> AttemptManager
fn start_attempt_race(manager: AttemptManager&, candidates: const DnsCandidate[:], now_ms: i64)
fn bind_winner_attempt(manager: AttemptManager&, winner_id: i32, is_alternative_h3: bool = false) -> bool
fn new_backoff_config(base: i64 = 100, cap: i64 = 10000, strat: JitterStrategy = JitterStrategy.FullJitter) -> BackoffConfig
fn compute_backoff_jitter_ms(cfg: const BackoffConfig&, attempt: i64, prev_sleep_ms: i64&, rng_seed: u64&) -> i64
fn new_host_circuit_breaker(max_wait_ms: i64 = 60000) -> HostCircuitBreaker
fn trip_circuit_breaker_if_exceeded(breaker: HostCircuitBreaker&, host_str: const u8[:], retry_after_ms: i64, now_mono_ns: i64) -> bool
fn is_host_circuit_broken(breaker: HostCircuitBreaker&, host_str: const u8[:], now_mono_ns: i64) -> bool
fn new_adaptive_retry_budget(ratio_pct: i64 = 20, min_per_sec: i64 = 2, window_dur_sec: i64 = 10) -> AdaptiveRetryBudget
fn parse_retry_after_ms(header_raw: const u8[:], now_unix_ms: i64) -> i64, bool
```

### Forward proxies, PROXY protocol, MASQUE, and Slowloris (`net/proxy.goose`, `net/http_connect.goose`, `net/socks5.goose`, `net/proxy_protocol.goose`, `net/masque.goose`, `net/slowloris.goose`)

Client and server codecs for HTTP CONNECT, SOCKS4/5, HAProxy PROXY v1/v2 with
CRC32c, RFC 9297/9298/9484 MASQUE tunnels, and ingress header-rate guards.

```goose
enum ProxyScheme { Direct, Http, Https, Socks4, Socks4a, Socks5, Socks5h }
struct ProxyServer { .. }
struct ProxyChain { .. }
struct ProxyHeader { .. }
struct MasqueTunnelSession { .. }
struct HeaderReader { .. }

fn new_direct_proxy_chain() -> ProxyChain
fn new_single_proxy_chain(ps: ProxyServer) -> ProxyChain
fn http_connect_client_handshake(sock_fd: i64, target_host: const u8[:], target_port: u16, proxy_auth: const u8[:], user_agent: const u8[:], timeout_ms: u32 = 5000) -> ConnectTunnelError
fn sanitize_tunnel_headers_for_origin(headers: http::HeaderMap&)
fn parse_authority_host_port(raw: const u8[:], default_port: u16, port_rule: PortRequirement) -> u8[..256], u16, bool
fn decode_basic_proxy_auth(header_val: const u8[:], out_login: u8[..128]&, out_pwd: u8[..256]&) -> bool
fn socks5_client_handshake(sock_fd: i64, scheme: ProxyScheme, target_host: const u8[:], target_port: u16, username: const u8[:], password: const u8[:], timeout_ms: u32 = 5000) -> Socks5Error
fn parse_socks5_client_greeting(buf: const u8[:]) -> Socks5ClientGreeting, SocksParseStatus
fn parse_socks5_client_request(buf: const u8[:]) -> SocksTarget, SocksParseStatus
fn encode_socks5_server_reply(rep_code: u8, bind_ip: const core::IpAddr&, bind_port: u16, out: u8[..32]&) -> bool
fn parse_socks4_client_request(buf: const u8[:]) -> SocksTarget, bool, SocksParseStatus
fn parse_proxy_header(wire: const u8[:]) -> ProxyHeader, i64, bool
fn parse_proxy_v1(wire: const u8[:]) -> ProxyHeader, i64, bool
fn parse_proxy_v2(wire: const u8[:]) -> ProxyHeader, i64, bool
fn format_proxy_v1<B>(hdr: const ProxyHeader&, out: B&) -> bool
fn format_proxy_v2<B>(hdr: const ProxyHeader&, out: B&) -> bool
fn append_proxy_v2_crc32c<B>(out: B&) -> bool
fn detect_and_strip_proxy_header(wire: const u8[:], out_hdr: ProxyHeader&) -> const u8[:], bool
fn encode_http_capsule<B>(out: B&, capsule_type: u64, payload: const u8[:]) -> bool
fn parse_http_capsule(src: const u8[:]) -> HttpCapsule, bool
fn encode_http_datagram<B>(out: B&, quarter_stream_id: u64, context_id: u64, payload: const u8[:]) -> bool
fn decode_http_datagram(wire: const u8[:]) -> u64, u64, const u8[:], bool
fn new_connect_udp_tunnel(proxy_url: const u8[:], target_host: const u8[:], target_port: u16, stream_id: u64 = 0, use_datagrams: bool = true) -> MasqueTunnelSession
fn new_connect_ip_tunnel(proxy_url: const u8[:], stream_id: u64 = 0, use_datagrams: bool = true) -> MasqueTunnelSession
fn build_masque_connect_request<B>(tunnel: const MasqueTunnelSession&, out_headers: http::HeaderMap&, out_path: B&) -> bool
fn send_packet<B>(tunnel: MasqueTunnelSession&, packet: const u8[:], out_wire: B&) -> bool
fn receive_capsule<B>(tunnel: MasqueTunnelSession&, capsule_wire: const u8[:], out_packet: B&) -> bool
fn receive_quic_datagram<B>(tunnel: MasqueTunnelSession&, datagram_frame_payload: const u8[:], out_packet: B&) -> bool
fn new_header_reader(cfg: SlowlorisDefenseConfig, start_mono_ns: i64) -> HeaderReader
fn feed_header_bytes(reader: HeaderReader&, chunk: const u8[:], now_mono_ns: i64) -> SlowlorisViolation
```

### Deterministic simulation testing (`net/dst.goose`)

Single-seed virtual clock, PRNG, TCP/UDP fault injection (fragmentation, RST,
drops, reordering, corruption, NAT rebinding), and trace digesting.

```goose
enum DstDir { AToB, BToA }
enum DstFaultProfile { Clean, FragmentedTcp, MidStreamRst, LossyQuic, Chaos }
root struct DstWorld { .. }

fn dst_fault_profile(profile: DstFaultProfile) -> DstFaultConfig
fn dst_init(world: DstWorld&, seed: u64, start_ns: u64 = 1000000000)
fn dst_shutdown(world: DstWorld&)
fn dst_add_endpoint(world: DstWorld&, ip4: u32, port: u16, clock_skew_ns: i64 = 0) -> u16, bool
fn dst_jump_clock(world: DstWorld&, delta_ns: u64)
fn dst_open_tcp_link(world: DstWorld&, ep_a: u16, ep_b: u16, faults: const DstFaultConfig&) -> u16, bool
fn dst_attach_host_pair(world: DstWorld&, host: Host&, link_id: u16, owner_a: u16, owner_b: u16) -> core::IoLink, core::IoLink, bool
fn dst_tcp_send(world: DstWorld&, link_id: u16, dir: DstDir, data: const u8[:]) -> i64, core::IoError
fn dst_tcp_recv(world: DstWorld&, link_id: u16, dir: DstDir, dst: u8[:]) -> i32, core::IoError
fn dst_tcp_inject_rst(world: DstWorld&, link_id: u16, dir: DstDir, delay_ns: u64 = 0) -> bool
fn dst_open_udp_link(world: DstWorld&, ep_a: u16, ep_b: u16, faults: const DstFaultConfig&) -> u16, bool
fn dst_udp_send(world: DstWorld&, link_id: u16, dir: DstDir, data: const u8[:]) -> bool
fn dst_udp_recv(world: DstWorld&, link_id: u16, dir: DstDir, dst: u8[:]) -> i32, u32, u16, bool
fn dst_schedule_timer(world: DstWorld&, timer_id: u64, delay_ns: u64, owner: u16, tag: u64) -> bool
fn dst_step(world: DstWorld&) -> DstStepResult
fn dst_run_until(world: DstWorld&, max_ns: u64, max_steps: i64 = 100000) -> i64
fn dst_step_host<D>(world: DstWorld&, host: Host&, driver: D&) -> i32
```

### Internal cross-file contracts

`scripts/check_module_isolation.py` treats this table and the blocks above as
the visibility boundary for cross-file calls inside `net/`.

| Function | File | Description |
| :--- | :--- | :--- |
| `alloc_rio_tx_buf` | `net/accel.goose` | Pops a 4 KB TX buffer slot and slab offset from the RIO free list |
| `ensure_reactor_accel_slab` | `net/accel.goose` | Grows `accel.slab` lazily to `REACTOR_ACCEL_SLAB_BYTES` |
| `init_rio_tx_pool` | `net/accel.goose` | Allocates the accelerator slab and fills the RIO TX free list |
| `init_uring_tx_pool` | `net/accel.goose` | Marks all `io_uring` per-slot TX buffer IDs unused without allocating the slab |
| `reactor_accel_slot_token` | `net/accel.goose` | Packs slot generation and index into a 64-bit `io_uring` or RIO token |
| `reactor_arm_uring_accept` | `net/accel.goose` | Queues a multishot `io_uring` accept SQE for `listener_fd` |
| `reactor_drain_rio_tx_cq_slots` | `net/accel.goose` | Drains completed RIO TX CQ entries into `out_done_slots` |
| `reactor_queue_kq_change` | `net/accel.goose` | Appends a `EVFILT_READ` kqueue change entry to the reactor batch |
| `release_rio_tx_buf` | `net/accel.goose` | Returns a RIO TX buffer index to the reactor free stack |
| `native_af_xdp_probe` | `net/driver/af_xdp.goose` | Probes host AF_XDP support in `shim/af_xdp.c` |
| `native_dpdk_probe` | `net/driver/dpdk.goose` | Probes host DPDK support in `shim/dpdk.c` |
| `kevent_bytes_available` | `net/driver/kqueue.goose` | Returns kernel-buffered readable byte count from an `EVFILT_READ` kevent |
| `kevent_prep_read` | `net/driver/kqueue.goose` | Populates a `Kevent` for `EVFILT_READ` registration |
| `kevent_prep_write` | `net/driver/kqueue.goose` | Populates a `Kevent` for `EVFILT_WRITE` registration |
| `kqueue_poll_slice` | `net/driver/kqueue.goose` | Submits `changes` and waits for kernel events on `kq_fd` |
| `native_kqueue_close` | `net/driver/kqueue.goose` | Closes a native kqueue descriptor |
| `native_kqueue_create` | `net/driver/kqueue.goose` | Creates a native kqueue descriptor |
| `native_kqueue_probe` | `net/driver/kqueue.goose` | Probes host kqueue support |
| `init_transport_driver` | `net/driver/manager.goose` | Detects the host platform and initializes the configured transport driver |
| `native_rio_available` | `net/driver/rio.goose` | Reports whether Windows RIO entrypoints loaded from `mswsock.dll` |
| `native_rio_cancel_accept` | `net/driver/rio.goose` | Cancels pending RIO accept operations on `listen_fd` |
| `native_rio_close_cq` | `net/driver/rio.goose` | Closes a native Windows RIO completion queue handle |
| `native_rio_create_cq` | `net/driver/rio.goose` | Creates a native Windows RIO completion queue of size `queue_size` |
| `native_rio_create_rq_ctx` | `net/driver/rio.goose` | Creates a Windows RIO request queue bound to `sock_fd` and CQs |
| `native_rio_dequeue_or_wait` | `net/driver/rio.goose` | Dequeues RIO completions or waits up to `timeout_ms` on `cq_id` |
| `native_rio_dequeue_slice` | `net/driver/rio.goose` | Non-blocking dequeue of completed entries from a Windows RIO CQ |
| `native_rio_deregister_buffer` | `net/driver/rio.goose` | Deregisters a page-locked Windows RIO memory buffer handle |
| `native_rio_hs_lock` | `net/driver/rio.goose` | Acquires the mutex guarding the TLS-over-RIO handshake bridge and CQ drain |
| `native_rio_hs_unlock` | `net/driver/rio.goose` | Releases the mutex guarding the TLS-over-RIO handshake bridge and CQ drain |
| `native_rio_is_listener` | `net/driver/rio.goose` | Reports whether `sock_fd` was opened as a RIO listener socket |
| `native_rio_poll_accept` | `net/driver/rio.goose` | Polls a RIO listener socket for an accepted descriptor |
| `native_rio_post_recv` | `net/driver/rio.goose` | Posts an asynchronous RIO receive into a registered buffer slice |
| `native_rio_post_send` | `net/driver/rio.goose` | Posts an asynchronous RIO send from a registered buffer slice |
| `native_rio_probe` | `net/driver/rio.goose` | Probes host Windows RIO support |
| `native_rio_register_slice` | `net/driver/rio.goose` | Registers a byte slice as a page-locked Windows RIO buffer |
| `rio_listen` | `net/driver/rio.goose` | Creates a Windows RIO TCP listening socket after validating host and backlog |
| `rio_wait_cq` | `net/driver/rio.goose` | Arms `RIONotify` and waits up to `timeout_ms` for CQ completions |
| `rio_drain_completions` | `net/driver/rio_hs_internal.goose` | Drains completed RIO operations into `out_results` and reports CQ corruption as `-1` |
| `rio_hs_is_active` | `net/driver/rio_hs_internal.goose` | Reports whether `fd` owns the active non-quarantined RIO handshake bridge |
| `rio_hs_recv` | `net/driver/rio_hs_internal.goose` | Does a blocking receive over Windows RIO during TLS server handshake |
| `rio_hs_send` | `net/driver/rio_hs_internal.goose` | Does a blocking send over Windows RIO during TLS server handshake |
| `native_smartnic_probe` | `net/driver/smartnic.goose` | Probes SmartNIC hardware offload support in `shim/smartnic.c` |
| `smartnic_has_device_offload` | `net/driver/smartnic.goose` | Reports whether inline SmartNIC TLS device offload is available |
| `smartnic_probe_ktls` | `net/driver/smartnic.goose` | Reports whether Linux kTLS socket offload is available |
| `detect_target_platform` | `net/driver/types.goose` | Maps `native_host_platform()` to `TargetPlatform` |
| `driver_has_cap` | `net/driver/types.goose` | Tests whether capability bit `cap` is set in `caps` |
| `driver_kind_name` | `net/driver/types.goose` | Returns a display name for a `TransportDriverKind` value |
| `native_host_platform` | `net/driver/types.goose` | Returns the compile-time OS platform code from `shim/tcp.c` |
| `timeout_ms_to_ns` | `net/driver/types.goose` | Converts millisecond timeout (`< 0` infinite) to nanoseconds with saturation |
| `native_uring_close` | `net/driver/uring.goose` | Closes a native Linux `io_uring` ring descriptor |
| `native_uring_create` | `net/driver/uring.goose` | Creates a native Linux `io_uring` ring with `entries` and `flags` |
| `native_uring_probe` | `net/driver/uring.goose` | Probes host Linux `io_uring` support |
| `native_uring_stage_sqes` | `net/driver/uring.goose` | Stages SQEs into the mmap submission ring without calling `io_uring_enter` |
| `uring_alloc_pbuf_ring` | `net/driver/uring.goose` | Allocates and registers a power-of-two `IORING_REGISTER_PBUF_RING` slab |
| `uring_free_pbuf_ring` | `net/driver/uring.goose` | Unregisters and unmaps a provided-buffer ring handle |
| `uring_prep_accept_multishot` | `net/driver/uring.goose` | Prepares a multishot `IORING_OP_ACCEPT` SQE |
| `uring_prep_cancel` | `net/driver/uring.goose` | Prepares an `IORING_OP_ASYNC_CANCEL` SQE for `tag_to_cancel` |
| `uring_prep_poll_add` | `net/driver/uring.goose` | Prepares an `IORING_OP_POLL_ADD` SQE for `poll_mask` |
| `uring_prep_poll_remove` | `net/driver/uring.goose` | Prepares an `IORING_OP_POLL_REMOVE` SQE targeting `target_user_data` |
| `uring_prep_send_slice` | `net/driver/uring.goose` | Prepares a `URING_OP_SEND` SQE referencing `buf` until CQE completion |
| `uring_prep_sqe_recv_multishot` | `net/driver/uring.goose` | Prepares a multishot provided-buffer `IORING_OP_RECV` SQE |
| `uring_read_pbuf` | `net/driver/uring.goose` | Copies up to `len` bytes from provided buffer `bid` into `dst` |
| `uring_recycle_pbuf` | `net/driver/uring.goose` | Returns provided buffer `bid` to the kernel ring tail |
| `uring_submit_sqes` | `net/driver/uring.goose` | Submits staged SQEs into `ring_fd` via `io_uring_enter` |
| `uring_wait_cqes` | `net/driver/uring.goose` | Waits up to `timeout_ns` for `min_complete` CQEs from `ring_fd` |
| `dst_apply_ecn_fault` | `net/dst_internal.goose` | Applies configured ECN bleaching or modification faults to a 2-bit ECN mark |
| `dst_check_transient_io_fault` | `net/dst_internal.goose` | Increments `io_op_seq` and injects periodic `EINTR` faults |
| `dst_dispatch_tcp_data` | `net/dst_internal.goose` | Delivers one scheduled TCP chunk from the payload arena to its destination queue or bridge |
| `dst_dispatch_tcp_fin` | `net/dst_internal.goose` | Delivers a scheduled TCP FIN event and propagates clean or unclean EOF |
| `dst_dispatch_tcp_rst` | `net/dst_internal.goose` | Delivers a scheduled TCP RST event and marks the link direction reset |
| `dst_dispatch_udp_dgram` | `net/dst_internal.goose` | Delivers one scheduled UDP datagram into `world.udp_inbox` |
| `dst_find_earliest_event_idx` | `net/dst_internal.goose` | Finds the index of the event with lowest `(deliver_ns, seq)` |
| `dst_maybe_rebind_udp_port` | `net/dst_internal.goose` | Randomly rebinds a DST endpoint's ephemeral UDP port using `prob_ppm` |
| `dst_maybe_reclaim_arena` | `net/dst_internal.goose` | Clears `world.payload_arena` when no pending DST events remain |
| `dst_mix_event` | `net/dst_internal.goose` | Mixes event metadata and payload bytes into `world.trace_digest` |
| `dst_pop_earliest_event` | `net/dst_internal.goose` | Removes and returns the earliest scheduled event in `(deliver_ns, seq)` order |
| `dst_push_event` | `net/dst_internal.goose` | Appends a `DstEvent` with captured pipe generation if queue capacity allows |
| `dst_roll_ppm` | `net/dst_internal.goose` | Samples a Bernoulli trial with probability `prob_ppm / 1_000_000` |
| `dst_sample_latency_ns` | `net/dst_internal.goose` | Samples a nanosecond latency uniformly in `[min_ns, max_ns]` |
| `dst_schedule_tcp_chunks` | `net/dst_internal.goose` | Fragments `data` and schedules ordered TCP delivery events for `dir` |
| `dst_schedule_udp_copy` | `net/dst_internal.goose` | Copies UDP payload into the arena and schedules one datagram delivery event |
| `dst_sync_clock` | `net/dst_internal.goose` | Advances `world.now_ns` to `target_ns` and records skipped virtual time |
| `dst_tcp_dir_avail_window` | `net/dst_internal.goose` | Computes available receive window bytes for a TCP link direction |
| `dst_tcp_next_fifo_ns` | `net/dst_internal.goose` | Samples the next FIFO delivery timestamp for a TCP link direction |
| `dst_tcp_schedule_rst` | `net/dst_internal.goose` | Schedules a TCP RST delivery event if one has not already been sent on `dir` |
| `new_dns_candidate` | `net/happy_eyeballs.goose` | Constructs a `DnsCandidate` with family, IP, port, protocol, and precedence |
| `build_http_connect_request` | `net/http_connect.goose` | Builds a sanitized HTTP CONNECT request for tunneling through a proxy |
| `verify_connect_tunnel_response` | `net/http_connect.goose` | Validates HTTP CONNECT status and rejects trailing buffered bytes |
| `async_write_direct` | `net/internal.goose` | Writes directly to a non-blocking TCP socket and buffers unsent bytes in `BackPressure` |
| `async_write_drain_existing` | `net/internal.goose` | Attempts to flush queued `BackPressure` bytes before writing new data |
| `async_write_spill_cork` | `net/internal.goose` | Flushes `CorkBuffer` before writing new data or spilling into `BackPressure` |
| `backpressure_compact` | `net/internal.goose` | Compacts consumed prefix bytes out of `bp.data` and resets `pending_removal` |
| `backpressure_data` | `net/internal.goose` | Returns the unconsumed byte slice remaining in `BackPressure` |
| `backpressure_erase` | `net/internal.goose` | Advances `bp.pending_removal` and `bp.total_drained` by `n` bytes |
| `check_execute_deferred_shutdown` | `net/internal.goose` | Issues `SHUT_WR` when `bp.shutdown_pending` is set and the socket stays open |
| `copy_datagram_to_arena` | `net/internal.goose` | Copies one `UdpDatagram` into a fixed slot of the 47104-byte batch arena |
| `ensure_shared_buf_len` | `net/internal.goose` | Resizes the shared 64 KB recv buffer up to `eff_max` bytes |
| `epoll_wait_direct` | `net/internal.goose` | Waits for epoll or WASM loopback readiness into parallel fd and udata slices |
| `epoll_wait_events_direct` | `net/internal.goose` | Waits for epoll or WASM loopback readiness including per-event flag masks |
| `ip_family_to_native_i32` | `net/internal.goose` | Maps `IpFamily` enum values to `shim/tcp.c` integer codes |
| `native_adopt_socket` | `net/internal.goose` | Wraps a raw OS socket handle in `shim/tcp.c` |
| `native_consume_reload_signal` | `net/internal.goose` | Reads and clears a pending reload signal flag in `shim/tcp.c` |
| `native_epoll_add` | `net/internal.goose` | Registers a socket descriptor and event mask on an epoll handle |
| `native_epoll_close` | `net/internal.goose` | Closes an epoll or WSAPoll multiplexer handle |
| `native_epoll_create` | `net/internal.goose` | Creates an epoll or WSAPoll multiplexer handle |
| `native_epoll_del` | `net/internal.goose` | Removes a socket descriptor from an epoll handle |
| `native_epoll_mod` | `net/internal.goose` | Updates interest flags and user data for a registered epoll descriptor |
| `native_fs_disk_usage_percent` | `net/internal.goose` | Queries filesystem disk usage percentage for `path` |
| `native_fs_file_mtime` | `net/internal.goose` | Queries file modification timestamp for `path` |
| `native_install_shutdown_signals` | `net/internal.goose` | Installs OS shutdown and reload signal handlers |
| `native_net_get_local_ips` | `net/internal.goose` | Writes local interface IP addresses into `out_buf` |
| `native_net_pool_lock` | `net/internal.goose` | Acquires the global mutex guarding shared connection pool state |
| `native_net_pool_unlock` | `net/internal.goose` | Releases the global mutex guarding shared connection pool state |
| `native_net_resolve_host` | `net/internal.goose` | Resolves hostname records for `ip_family` into `out_buf` |
| `native_online_cpu_count` | `net/internal.goose` | Returns the number of online logical CPUs |
| `native_pipe_close` | `net/internal.goose` | Closes both descriptors of an OS pipe created for splicing |
| `native_pipe_create` | `net/internal.goose` | Creates an OS pipe pair for zero-copy TCP splicing |
| `native_set_cpu_affinity` | `net/internal.goose` | Pins the calling thread to `cpu_id` |
| `native_shutdown_requested` | `net/internal.goose` | Reports whether a shutdown signal has been latched |
| `native_tcp_accept` | `net/internal.goose` | Accepts a TCP connection with optional millisecond timeout |
| `native_tcp_accept_info` | `net/internal.goose` | Accepts a TCP connection and returns peer and local address metadata |
| `native_tcp_accept_nonblocking` | `net/internal.goose` | Does a non-blocking `accept` on `listener_fd` |
| `native_tcp_cleanup` | `net/internal.goose` | Shuts down platform socket subsystem state |
| `native_tcp_close` | `net/internal.goose` | Closes a native OS socket descriptor |
| `native_tcp_connect_begin` | `net/internal.goose` | Starts a non-blocking TCP connect and writes initial state to `out_state` |
| `native_tcp_connect_ex` | `net/internal.goose` | Connects a TCP socket with timeout, IP family, and optional local bind address |
| `native_tcp_connect_ip` | `net/internal.goose` | Connects a TCP socket directly to a numeric IP literal |
| `native_tcp_connect_opts_begin` | `net/internal.goose` | Starts a non-blocking TCP connect with mark, TTL, MSS, buffers, and keepalive options |
| `native_tcp_connect_poll` | `net/internal.goose` | Polls completion of an in-flight non-blocking TCP connect |
| `native_tcp_connect_status` | `net/internal.goose` | Reads `SO_ERROR` connect status for an async TCP socket |
| `native_tcp_connect_unix` | `net/internal.goose` | Connects a blocking Unix domain stream socket to `path` |
| `native_tcp_get_notsent_bytes` | `net/internal.goose` | Queries unsent bytes queued in the kernel TCP send buffer |
| `native_tcp_get_peer_ip` | `net/internal.goose` | Writes the connected peer IP string into `out_ip` |
| `native_tcp_get_peer_port` | `net/internal.goose` | Returns the connected peer TCP port |
| `native_tcp_get_readable_bytes` | `net/internal.goose` | Queries readable bytes available in the kernel receive buffer |
| `native_tcp_getsockname_port` | `net/internal.goose` | Returns the local bound TCP port for `sock_fd` |
| `native_tcp_init` | `net/internal.goose` | Initializes platform socket subsystem state |
| `native_tcp_last_error` | `net/internal.goose` | Returns the last platform socket error code |
| `native_tcp_listen` | `net/internal.goose` | Creates a TCP listening socket on `host:port` |
| `native_tcp_listen_dual` | `net/internal.goose` | Creates a dual-stack TCP listening socket with flags |
| `native_tcp_listen_unix` | `net/internal.goose` | Creates a Unix domain stream listening socket at `path` |
| `native_tcp_recv` | `net/internal.goose` | Reads bytes from a TCP socket with millisecond timeout |
| `native_tcp_recv_peek` | `net/internal.goose` | Peeks bytes from a TCP socket using `MSG_PEEK` |
| `native_tcp_send` | `net/internal.goose` | Sends bytes on a TCP socket |
| `native_tcp_send2` | `net/internal.goose` | Sends header followed by payload bytes on a TCP socket |
| `native_tcp_send_fastopen` | `net/internal.goose` | Sends data with TCP Fast Open on `sock_fd` |
| `native_tcp_send_fastopen_to` | `net/internal.goose` | Sends TCP Fast Open data to `host:port` |
| `native_tcp_set_cork` | `net/internal.goose` | Toggles `TCP_CORK` or `TCP_NOPUSH` on `sock_fd` |
| `native_tcp_set_defer_accept` | `net/internal.goose` | Sets `TCP_DEFER_ACCEPT` timeout in seconds |
| `native_tcp_set_fastopen` | `net/internal.goose` | Enables server-side TCP Fast Open with queue length `qlen` |
| `native_tcp_set_incoming_cpu` | `net/internal.goose` | Sets `SO_INCOMING_CPU` steering on `sock_fd` |
| `native_tcp_set_keepalive_params` | `net/internal.goose` | Configures `SO_KEEPALIVE` idle, interval, and probe count |
| `native_tcp_set_linger` | `net/internal.goose` | Configures `SO_LINGER` enable flag and timeout seconds |
| `native_tcp_set_mss` | `net/internal.goose` | Sets `TCP_MAXSEG` maximum segment size on `sock_fd` |
| `native_tcp_set_nodelay` | `net/internal.goose` | Toggles `TCP_NODELAY` on `sock_fd` |
| `native_tcp_set_nonblocking` | `net/internal.goose` | Toggles non-blocking mode on `sock_fd` |
| `native_tcp_set_quickack` | `net/internal.goose` | Toggles `TCP_QUICKACK` on `sock_fd` |
| `native_tcp_set_rcvbuf` | `net/internal.goose` | Sets `SO_RCVBUF` size in bytes on `sock_fd` |
| `native_tcp_set_reuseaddr` | `net/internal.goose` | Toggles `SO_REUSEADDR` on `sock_fd` |
| `native_tcp_set_reuseport` | `net/internal.goose` | Toggles `SO_REUSEPORT` on `sock_fd` |
| `native_tcp_set_sndbuf` | `net/internal.goose` | Sets `SO_SNDBUF` size in bytes on `sock_fd` |
| `native_tcp_set_syn_retries` | `net/internal.goose` | Sets `TCP_SYNCNT` SYN retry limit on `sock_fd` |
| `native_tcp_set_tclass` | `net/internal.goose` | Sets `IPV6_TCLASS` traffic class byte on `sock_fd` |
| `native_tcp_set_tos` | `net/internal.goose` | Sets `IP_TOS` type-of-service byte on `sock_fd` |
| `native_tcp_set_ttl` | `net/internal.goose` | Sets IPv4 TTL or IPv6 hop limit on `sock_fd` |
| `native_tcp_set_user_timeout` | `net/internal.goose` | Sets `TCP_USER_TIMEOUT` in milliseconds on `sock_fd` |
| `native_tcp_shutdown` | `net/internal.goose` | Calls `shutdown(2)` with mode `how` on `sock_fd` |
| `native_tcp_splice_chunk` | `net/internal.goose` | Splices up to `max_bytes` between sockets through an OS pipe |
| `native_udp_bind` | `net/internal.goose` | Binds a UDP socket to `host:port` |
| `native_udp_open_dual` | `net/internal.goose` | Opens a dual-stack UDP socket bound to `bind_ip:bind_port` |
| `native_udp_recvfrom` | `net/internal.goose` | Receives one IPv4 UDP datagram with timeout |
| `native_udp_recvfrom_dual` | `net/internal.goose` | Receives one dual-stack UDP datagram and peer address |
| `native_udp_recvfrom_meta` | `net/internal.goose` | Receives one UDP datagram with peer address, ECN, and local IP metadata |
| `native_udp_recvmmsg` | `net/internal.goose` | Receives a batch of UDP datagrams into parallel arena arrays |
| `native_udp_sendmmsg` | `net/internal.goose` | Sends a batch of UDP datagrams from parallel arena arrays |
| `native_udp_sendto_dual` | `net/internal.goose` | Sends one dual-stack UDP datagram to `dst_ip:dst_port` |
| `native_udp_sendto_ip4` | `net/internal.goose` | Sends one IPv4 UDP datagram to numeric address and port |
| `native_udp_set_ecn` | `net/internal.goose` | Enables or disables UDP ECN ancillary control data |
| `native_udp_set_gro` | `net/internal.goose` | Enables or disables `UDP_GRO` receive offloading |
| `native_udp_set_gso` | `net/internal.goose` | Sets `UDP_SEGMENT` GSO segment size in bytes |
| `native_udp_set_pktinfo` | `net/internal.goose` | Enables or disables local destination address `PKTINFO` metadata |
| `parse_ipv4_literal` | `net/internal.goose` | Parses a strict dotted-decimal IPv4 literal into 4 network-order octets |
| `promote_pending_cork_to_bp` | `net/internal.goose` | Moves stashed `pending_cork` bytes into `bp.data` once `bp.data` empties |
| `record_batch_recv_stats` | `net/internal.goose` | Updates receive counters and batch count on `UdpBatchQueue` |
| `record_batch_sent_stats` | `net/internal.goose` | Updates send counters and shifts unsent entries on `UdpBatchQueue` |
| `remaining_connect_timeout_ms` | `net/internal.goose` | Computes remaining milliseconds until `deadline_ns` |
| `stash_remaining_cork_for_shutdown` | `net/internal.goose` | Copies unsent `CorkBuffer` bytes into `bp.pending_cork` without aliasing |
| `tcp_connect_finish` | `net/internal.goose` | Finalizes a non-blocking TCP connect and returns true on success |
| `tcp_connect_unix_begin` | `net/internal.goose` | Starts a non-blocking Unix domain socket connect after path-length check |
| `tcp_sendv_multi` | `net/internal.goose` | Loops over an `IoVecArray` sending chunks sequentially |
| `tcp_sendv_one` | `net/internal.goose` | Sends the first vector chunk in an `IoVecArray` via `tcp_send` |
| `tcp_sendv_two` | `net/internal.goose` | Sends the first two chunks in an `IoVecArray` via `tcp_send2` |
| `tunnel_slot_to_fd` | `net/internal.goose` | Packs `TUNNEL_FD_TAG`, generation, and slot index into a tunnel descriptor |
| `uncork_flush_direct` | `net/internal.goose` | Flushes pending `CorkBuffer` bytes directly onto `fd` |
| `uncork_spill_to_bp` | `net/internal.goose` | Spills remaining `CorkBuffer` bytes into `BackPressure` |
| `unpack_arena_to_datagram` | `net/internal.goose` | Copies one received slot from the batch arena into a `UdpDatagram` |
| `host_next_timer_ns` | `net/io_host.goose` | Returns the earliest active timer deadline on `host` in nanoseconds |
| `link_abort` | `net/io_host.goose` | Aborts `link` with `SO_LINGER(1, 0)` RST or virtual RST and releases its slot |
| `link_add_timer` | `net/io_host.goose` | Schedules a one-shot or periodic timer routed to `owner` on `host` |
| `link_cancel_timer` | `net/io_host.goose` | Cancels an active timer on `host` by `timer_id` |
| `link_local_port` | `net/io_host.goose` | Returns the OS-assigned local TCP port for a listening or connected `link` |
| `link_peer_ip_port` | `net/io_host.goose` | Writes the remote peer IP string and returns the peer port for `link` |
| `link_send2` | `net/io_host.goose` | Sends `head` followed by `tail` in one atomic submission on `link` |
| `link_set_rx_paused` | `net/io_host.goose` | Pauses or resumes incoming byte delivery for `link` |
| `link_shutdown_write` | `net/io_host.goose` | Half-closes the write direction of `link` |
| `alloc_host_slot` | `net/io_host_internal.goose` | Allocates or reuses an `IoLinkSlot` with a non-zero generation |
| `clamp_host_timeout` | `net/io_host_internal.goose` | Clamps poll timeout to zero when wakes or virtual work are pending, or to next timer |
| `ensure_rx_scratch` | `net/io_host_internal.goose` | Makes sure the host RX scratch buffer holds at least `NET_HOST_RX_CAP` bytes |
| `finalize_closing_host_slot` | `net/io_host_internal.goose` | Completes quarantine and recycles a closing slot once all inflight flags clear |
| `host_match_any_link` | `net/io_host_internal.goose` | Validates an `IoLink` against active or closing slots matching its generation |
| `host_match_any_uring_tag` | `net/io_host_internal.goose` | Unpacks and generation-validates an `io_uring` CQE `user_data` tag |
| `host_match_link` | `net/io_host_internal.goose` | Validates an `IoLink` against active `in_use` slots matching its generation |
| `host_rio_rx_offset` | `net/io_host_internal.goose` | Returns the 8 KB-strided RX slab offset for `slot` |
| `host_rio_tx_offset` | `net/io_host_internal.goose` | Returns the 8 KB-strided TX slab offset (`+4096`) for `slot` |
| `host_slot_link` | `net/io_host_internal.goose` | Builds a packed `IoLink` handle from `host.links[slot]` |
| `init_host_backend` | `net/io_host_internal.goose` | Opens epoll shards and probes preferred `io_uring`, RIO, or kqueue backends |
| `io_error_from_errno` | `net/io_host_internal.goose` | Maps a POSIX errno code to `core::IoError` |
| `io_error_from_uring_res` | `net/io_host_internal.goose` | Maps a negative `io_uring` CQE result code to `core::IoError` |
| `make_host_accel_slab` | `net/io_host_internal.goose` | Allocates the 2 MB accelerator slab when `io_uring` or RIO is enabled |
| `post_rio_slot_recv` | `net/io_host_internal.goose` | Posts an asynchronous RIO receive for an open slot if none is inflight |
| `rearm_uring_partial_tx` | `net/io_host_internal.goose` | Re-arms an `io_uring` send SQE for the unsent tail of a slot TX buffer |
| `release_host_slot` | `net/io_host_internal.goose` | Quarantines non-virtual slots or frees virtual slots back to the freelist |
| `send_accel_slab_tx` | `net/io_host_internal.goose` | Copies data into the slot TX slab and submits via RIO or `io_uring` |
| `submit_accel_uring_tx` | `net/io_host_internal.goose` | Submits an `io_uring` send SQE referencing `[tx_off..tx_end]` of `accel_slab` |
| `sync_slot_interest` | `net/io_host_internal.goose` | Updates epoll, kqueue, or `io_uring` readiness interest for a slot |
| `virt_link_insert` | `net/io_host_internal.goose` | Inserts a virtual link slot at the head of the intrusive `virt_head` list |
| `dispatch_host_timers` | `net/io_host_loop_internal.goose` | Reschedules or retires expired timers before emitting timer events |
| `dispatch_host_wakes` | `net/io_host_loop_internal.goose` | Snapshots and dispatches queued wakes while keeping re-entrant wakes |
| `dispatch_virtual_links` | `net/io_host_loop_internal.goose` | Snapshots the virtual link list and emits writable and readable events |
| `poll_epoll_backend` | `net/io_host_loop_internal.goose` | Polls single or sharded epoll handles and dispatches readiness events |
| `poll_kqueue_backend` | `net/io_host_loop_internal.goose` | Flushes kqueue changes, waits for kevents, and dispatches readiness events |
| `poll_rio_backend` | `net/io_host_loop_internal.goose` | Drains or waits on the Windows RIO CQ and dispatches completions |
| `poll_uring_backend` | `net/io_host_loop_internal.goose` | Waits for Linux `io_uring` CQEs and dispatches completions |
| `network_anonymization_key_equals` | `net/isolation.goose` | Compares all partition fields of two `NetworkAnonymizationKey` values |
| `decode_address_assign_entries` | `net/masque.goose` | Decodes RFC 9484 `ADDRESS_ASSIGN` entries transactionally into `out` |
| `decode_route_advertisement_entries` | `net/masque.goose` | Decodes RFC 9484 `ROUTE_ADVERTISEMENT` entries transactionally into `out` |
| `find_by_tag` | `net/poller.goose` | Looks up an active registration slot index by event `tag` |
| `find_registration` | `net/poller.goose` | Looks up an active registration slot index by socket `fd` |
| `poller_deregister_fd` | `net/poller.goose` | Validates an `i64` descriptor fits `i32` and deregisters it from `Poller` |
| `poller_register_fd` | `net/poller.goose` | Registers an `i64` descriptor with `core::POLL_*` flags on `Poller` |
| `set_socket_timeout` | `net/poller.goose` | Sets or clears a 4-second coarse timeout on a registered socket |
| `simulate_read_ready` | `net/poller.goose` | Marks a registered socket read-ready in simulated poller state |
| `simulate_write_ready` | `net/poller.goose` | Marks a registered socket write-ready in simulated poller state |
| `advance_coarse_clock` | `net/poller_internal.goose` | Advances the 4-second coarse timeout wheel tick counter |
| `apply_trigger_clear_mask` | `net/poller_internal.goose` | Clears reported readiness bits in Edge mode or write bit in Level mode |
| `check_expired_timers` | `net/poller_internal.goose` | Emits events for active `Poller` timers whose deadline has elapsed |
| `check_wake_events` | `net/poller_internal.goose` | Drains queued wake tags into `out_events` |
| `clamp_timeout_to_timers` | `net/poller_internal.goose` | Clamps poll timeout to zero for pending work or to the earliest timer |
| `dispatch_expired_registration` | `net/poller_internal.goose` | Emits a timeout event for a registration whose coarse deadline expired |
| `dispatch_pending_coarse_timeout` | `net/poller_internal.goose` | Emits a queued `COARSE_TIMEOUT_PENDING` event for a registration |
| `flush_socket_writes` | `net/poller_internal.goose` | Sends buffered connection bytes directly on `fd` and handles would-block |
| `is_live_os_socket_fd` | `net/poller_internal.goose` | Checks whether `fd` refers to a live OS socket descriptor |
| `next_poller_reg_gen` | `net/poller_internal.goose` | Increments a non-zero 32-bit `Poller` registration generation |
| `poll_flags_to_interest` | `net/poller_internal.goose` | Maps `core::POLL_READ` and `core::POLL_WRITE` flags to `PollInterest` |
| `poller_bind_native_deregister` | `net/poller_internal.goose` | Removes a registration from epoll, kqueue, or `io_uring` backends |
| `poller_bind_native_registration` | `net/poller_internal.goose` | Adds a registration to epoll, kqueue, or `io_uring` backends |
| `poller_mod_native_registration` | `net/poller_internal.goose` | Updates a registration on epoll, kqueue, or `io_uring` backends |
| `poller_poll_native_drivers` | `net/poller_internal.goose` | Polls RIO, `io_uring`, kqueue, and epoll backends into `out_events` |
| `poller_submit_uring_poll_remove` | `net/poller_internal.goose` | Submits an `IORING_OP_POLL_REMOVE` SQE for `old_tag` |
| `poller_uring_user_data` | `net/poller_internal.goose` | Packs registration generation and index into an `io_uring` `user_data` value |
| `reactor_cancel_uring_slot` | `net/poller_internal.goose` | Submits `io_uring` async cancels for an accelerated or quarantined slot |
| `reactor_submit_rio_tx` | `net/poller_internal.goose` | Copies `wire` into a RIO TX buffer and posts a RIO send |
| `reactor_try_open_kqueue` | `net/poller_internal.goose` | Creates a kqueue descriptor and activates `ReactorAccelMode.Kqueue` |
| `reactor_try_open_rio` | `net/poller_internal.goose` | Creates a RIO CQ, registers the slab, and activates `ReactorAccelMode.Rio` |
| `reactor_try_open_uring` | `net/poller_internal.goose` | Creates an `io_uring` ring with `pbuf_ring` and arms multishot accept |
| `uring_consume_poll_cqe` | `net/poller_internal.goose` | Decodes one `io_uring` poll CQE into `UringPoller` output arrays |
| `uring_submit_fd_poll` | `net/poller_internal.goose` | Submits a one-shot `io_uring` poll SQE for `fd` and `events` |
| `can_coalesce_h2_connection` | `net/pool.goose` | Checks RFC 9113 Section 9.1.1 HTTP/2 coalescing eligibility and SAN match |
| `find_group_index` | `net/pool.goose` | Looks up an existing `ConnectionGroup` slot index by `PoolKey` |
| `is_connection_healthy` | `net/pool.goose` | Validates pooled socket liveness, peeking when idle exceeds threshold |
| `origin_endpoint_equals` | `net/pool.goose` | Compares two non-overflowed `OriginEndpoint` values by port and folded host |
| `pool_key_equals` | `net/pool.goose` | Compares all 5 `PoolKey` dimensions for exact partition isolation |
| `reclaim_idle_origin_groups` | `net/pool.goose` | Evicts empty unused `ConnectionGroup` entries from `StreamPool` |
| `release_hpack_slot` | `net/pool.goose` | Releases any HPACK slot bound to `conn` under the pool lock |
| `acquire_connection_slot` | `net/pool_internal.goose` | Finds a closed or evictable slot index when `pool.conns` reaches capacity |
| `close_pooled_conn_fields` | `net/pool_internal.goose` | Closes transport, releases HPACK slot, clears `rx_buf`, and marks closed |
| `close_upstream_entry_fd` | `net/pool_internal.goose` | Closes and clears `entry.fd` on an `UpstreamConnEntry` |
| `compact_want_queue` | `net/pool_internal.goose` | Shifts unconsumed `WantQueue.head` entries down to index 0 |
| `enforce_group_socket_quota` | `net/pool_internal.goose` | Evicts idle sockets or blocks dial when a group hits `max_sockets_per_group` |
| `enforce_host_socket_quota` | `net/pool_internal.goose` | Evicts idle sockets or blocks dial when a host hits `max_conns_per_host` |
| `enforce_proxy_chain_socket_quota` | `net/pool_internal.goose` | Enforces `max_sockets_per_proxy` across non-direct proxy chains |
| `ensure_group_table_capacity` | `net/pool_internal.goose` | Reclaims idle groups when `pool.groups` is full for a new key |
| `evict_oldest_idle_connection` | `net/pool_internal.goose` | Closes the oldest idle connection across `pool.conns` |
| `evict_upstream_rdhup` | `net/pool_internal.goose` | Closes an upstream fd and increments `evicted_rdhup` after hangup or error |
| `finalize_idle_or_draining_conn` | `net/pool_internal.goose` | Closes draining or non-keepalive connections on release, or returns them idle |
| `find_group_slot_by_hash` | `net/pool_internal.goose` | Checks `hint_idx` then scans `pool.groups` for an exact `PoolKey` match |
| `group_record_closed` | `net/pool_internal.goose` | Decrements active or idle connection counts for a group on close |
| `has_empty_dns_label` | `net/pool_internal.goose` | Detects leading, trailing, or consecutive dots in a DNS hostname |
| `has_in_flight_attempt` | `net/pool_internal.goose` | Reports whether `AttemptManager` has a connecting or handshaking attempt |
| `is_all_numeric_dot_host` | `net/pool_internal.goose` | Reports whether a host string consists only of ASCII digits and dots |
| `is_epoll_rdhup_signaled` | `net/pool_internal.goose` | Tests whether event flags signal `POLL_ERROR`, `POLL_HANGUP`, or `EPOLLRDHUP` |
| `is_origin_group_unused` | `net/pool_internal.goose` | Reports whether a group has zero active, idle, dialing, and waiting entries |
| `is_pool_key_overflowed` | `net/pool_internal.goose` | Reports whether any string component in `PoolKey` overflowed capacity |
| `launch_next_candidate_attempt` | `net/pool_internal.goose` | Starts the next pending `AttemptManager` candidate at `now_ms` |
| `matches_upstream_partition` | `net/pool_internal.goose` | Matches an `UpstreamConnEntry` by NIK, TLS fingerprint, and endpoint |
| `pool_scheme_to_u64` | `net/pool_internal.goose` | Maps `PoolScheme` variants to stable integer hash tags |
| `populate_svcb_alpn_flags` | `net/pool_internal.goose` | Extracts `h3`, `h2`, and `http/1.1` ALPN flags from an HTTPS SVCB record |
| `populate_svcb_ip_hints` | `net/pool_internal.goose` | Formats IPv6 and IPv4 hints from an HTTPS SVCB record into metadata |
| `set_canonical_host` | `net/pool_internal.goose` | Copies `raw_host` into `dst` and ASCII-lowercases it |
| `synthesize_nat64_candidate` | `net/pool_internal.goose` | Synthesizes a NAT64 IPv6 candidate from an IPv4 seed when none is queued |
| `try_acquire_coalesced_conn` | `net/pool_internal.goose` | Attempts HTTP/2 coalesced acquisition and tracks negative pool matches |
| `try_acquire_direct_conn` | `net/pool_internal.goose` | Attempts exact-key pooled acquisition with optional liveness checks |
| `try_handoff_to_group_waiter` | `net/pool_internal.goose` | Hands a released healthy connection directly to the next queued waiter |
| `try_parse_retry_after_http_date` | `net/pool_internal.goose` | Parses an HTTP-date `Retry-After` value relative to `now_unix_ms` |
| `try_parse_retry_after_seconds` | `net/pool_internal.goose` | Parses a digit-only delta-seconds `Retry-After` value |
| `wyhash64_ascii_fold` | `net/pool_internal.goose` | ASCII-lowercases up to 256 bytes and computes a seeded 64-bit hash |
| `proxy_chain_equals` | `net/proxy.goose` | Compares two `ProxyChain` instances for directness and ordered hop equality |
| `parse_proxy_v2_ssl_tlv` | `net/proxy_protocol.goose` | Parses a PROXY protocol v2 `PP2_TYPE_SSL` TLV payload into `ProxySslInfo` |
| `compute_proxy_v2_crc32c` | `net/proxy_protocol_internal.goose` | Computes PROXY v2 CRC32c with the 4-byte checksum field treated as zero |
| `format_ipv4` | `net/proxy_protocol_internal.goose` | Formats 4 IPv4 octets as dotted-decimal ASCII into `out` |
| `format_ipv6` | `net/proxy_protocol_internal.goose` | Formats 16 IPv6 bytes as colon-separated hex groups into `out` |
| `format_proxy_v2_addresses` | `net/proxy_protocol_internal.goose` | Serializes PROXY v2 address and port bytes for the header family |
| `format_proxy_v2_tlvs` | `net/proxy_protocol_internal.goose` | Serializes ALPN, authority, unique ID, netns, and SSL PROXY v2 TLVs |
| `parse_ipv6_hex` | `net/proxy_protocol_internal.goose` | Parses an IPv6 text literal into 16 network-order bytes |
| `parse_port_decimal` | `net/proxy_protocol_internal.goose` | Parses a decimal TCP/UDP port in `0..65535` without leading zeros |
| `parse_proxy_v2_addresses` | `net/proxy_protocol_internal.goose` | Parses PROXY v2 address payloads (skipping interpretation on `LOCAL`) |
| `parse_proxy_v2_command` | `net/proxy_protocol_internal.goose` | Decodes version nibble `2` and `LOCAL`/`PROXY` command nibble |
| `parse_proxy_v2_family_transport` | `net/proxy_protocol_internal.goose` | Validates and decodes exact PROXY v2 address family and transport combinations |
| `parse_proxy_v2_tlvs` | `net/proxy_protocol_internal.goose` | Parses PROXY v2 TLV records from `tlv_offset` to `tlv_limit` into `hdr` |
| `pp2_write_u16_be` | `net/proxy_protocol_internal.goose` | Appends a big-endian `u16` to `out` |
| `pp2_write_u32_be` | `net/proxy_protocol_internal.goose` | Appends a big-endian `u32` to `out` |
| `proxy_span_slice` | `net/proxy_protocol_internal.goose` | Slices `raw` using a bounds-checked `ProxyTokenSpan` |
| `tokenize_proxy_v1_spans` | `net/proxy_protocol_internal.goose` | Splits a PROXY v1 text line into space-delimited token spans |
| `validate_proxy_v2_preamble` | `net/proxy_protocol_internal.goose` | Checks the 12-byte PROXY v2 magic preamble and 16-byte minimum header |
| `backpressure_append` | `net/tcp.goose` | Appends bytes to `BackPressure`, compacting consumed prefixes if needed |
| `backpressure_len` | `net/tcp.goose` | Returns queued unsent bytes remaining in `BackPressure` |
| `epoll_add` | `net/tcp.goose` | Registers a socket descriptor in epoll or WASM loopback |
| `epoll_close` | `net/tcp.goose` | Closes an epoll or WASM loopback handle |
| `epoll_create` | `net/tcp.goose` | Creates an epoll, WSAPoll, or WASM loopback handle |
| `epoll_del` | `net/tcp.goose` | Removes a socket descriptor from epoll or WASM loopback |
| `epoll_mod` | `net/tcp.goose` | Updates interest flags and user data on epoll or WASM loopback |
| `tcp_connect_status` | `net/tcp.goose` | Reads async connect `SO_ERROR` status (`0` ok, `1` refused, `2` unreachable, `3` timeout, `-1` invalid) |
| `tcp_recv_nonblocking_slice` | `net/tcp.goose` | Receives bytes from a non-blocking socket into `dst` |
| `tcp_recv_peek` | `net/tcp.goose` | Peeks bytes from a socket without consuming them (`-2` on would-block) |
| `tcp_set_linger` | `net/tcp.goose` | Configures `SO_LINGER` enable flag and linger timeout in seconds |
| `tcp_set_nonblocking` | `net/tcp.goose` | Configures non-blocking mode on a TCP or WASM loopback socket |
| `alloc_virtual_pipe_slot` | `net/transport.goose` | Allocates an unused virtual duplex pipe slot and resets its rings |
| `decode_tunnel_slot_fd` | `net/transport.goose` | Decodes a tunnel fd into its slot index while checking generation |
| `decode_virtual_pipe_fd` | `net/transport.goose` | Decodes a virtual pipe fd into slot index and endpoint flag with generation check |
| `free_virtual_pipe_slot` | `net/transport.goose` | Zeroizes ring storage and frees a virtual pipe slot |
| `is_tunnel_fd` | `net/transport.goose` | Tests whether `fd` carries `TUNNEL_FD_TAG` |
| `is_virtual_pipe_fd` | `net/transport.goose` | Tests whether `fd` carries `VIRTUAL_FD_TAG` |
| `virtual_pipe_close` | `net/transport.goose` | Closes one endpoint of a virtual duplex pipe |
| `virtual_pipe_gen_matches` | `net/transport.goose` | Checks that a virtual pipe slot is active with matching non-zero generation |
| `virtual_pipe_inject_rst` | `net/transport.goose` | Marks a virtual pipe endpoint reset to simulate TCP RST |
| `virtual_pipe_recv` | `net/transport.goose` | Reads bytes from the peer ring of a virtual duplex pipe |
| `virtual_pipe_send` | `net/transport.goose` | Writes bytes into the peer ring of a virtual duplex pipe |
| `append_connect_line` | `net/tunnel_internal.goose` | Validates host and appends `CONNECT host:port HTTP/1.1` and `Host` lines |
| `append_sanitized_header` | `net/tunnel_internal.goose` | Appends a prefixed header line after rejecting CR, LF, and NUL bytes |
| `append_socks5_addr_and_port` | `net/tunnel_internal.goose` | Appends SOCKS5 ATYP, address bytes, and big-endian port to `out` |
| `apply_assigned_ip` | `net/tunnel_internal.goose` | Applies an RFC 9484 `ADDRESS_ASSIGN` capsule payload to `MasqueTunnelSession` |
| `apply_route_advertisements` | `net/tunnel_internal.goose` | Applies an RFC 9484 `ROUTE_ADVERTISEMENT` capsule payload to `MasqueTunnelSession` |
| `check_slowloris_deadlines` | `net/tunnel_internal.goose` | Poisons `HeaderReader` if elapsed time exceeds header deadline |
| `decode_address_assign_entry` | `net/tunnel_internal.goose` | Decodes one RFC 9484 `ADDRESS_ASSIGN` entry and advances `cur` |
| `decode_address_request_entry` | `net/tunnel_internal.goose` | Decodes one RFC 9484 `ADDRESS_REQUEST` entry and advances `cur` |
| `decode_connect_udp_target_host` | `net/tunnel_internal.goose` | Percent-decodes an RFC 9298 target host while rejecting raw `:` and decoded `%` |
| `decode_route_entry` | `net/tunnel_internal.goose` | Decodes one RFC 9484 `ROUTE_ADVERTISEMENT` entry and advances `cur` |
| `decode_socks5_atyp_target` | `net/tunnel_internal.goose` | Decodes a SOCKS5 ATYP address and port starting at `atyp_off` |
| `detect_header_end_across_chunks` | `net/tunnel_internal.goose` | Detects `\r\n\r\n` across chunk boundaries using `HeaderReader` tail bytes |
| `find_null_byte_bounded` | `net/tunnel_internal.goose` | Scans for a NUL terminator starting at `start` within `max_len` bytes |
| `has_ctrl_or_space_bytes` | `net/tunnel_internal.goose` | Reports whether a slice is empty or contains CTL, space, or DEL bytes |
| `has_final_connect_header_terminator` | `net/tunnel_internal.goose` | Checks that the final non-1xx CONNECT response block ends with `\r\n\r\n` |
| `has_zero_host_bits` | `net/tunnel_internal.goose` | Checks that IP address host bits outside `prefix_len` are zero (RFC 9484) |
| `is_valid_connect_host` | `net/tunnel_internal.goose` | Validates an unbracketed host or bracketed IPv6 literal for HTTP CONNECT |
| `is_valid_ip_range` | `net/tunnel_internal.goose` | Checks that `start_ip <= end_ip` for equal-length IP byte slices |
| `is_valid_unbracketed_host` | `net/tunnel_internal.goose` | Rejects CTL, space, userinfo, path, query, and fragment bytes in hostnames |
| `parse_bracketed_authority` | `net/tunnel_internal.goose` | Parses `[ipv6]` or `[ipv6]:port` authority strings under `PortRequirement` |
| `parse_connect_response_block` | `net/tunnel_internal.goose` | Parses status code and block end offset from one HTTP CONNECT response block |
| `parse_strict_port_u16` | `net/tunnel_internal.goose` | Parses an ASCII decimal port in `1..65535` with strict digit validation |
| `read_socks4a_domain_target` | `net/tunnel_internal.goose` | Reads a NUL-terminated SOCKS4a domain name into `SocksTarget` |
| `recv_exact_socks5_bytes` | `net/tunnel_internal.goose` | Reads exactly `dst.len` bytes from `sock_fd` within `timeout_ms` |
| `recv_socks5_connect_reply_wire` | `net/tunnel_internal.goose` | Reads a 4-byte SOCKS5 reply header then exact address and port bytes |
| `socks5_needed_length` | `net/tunnel_internal.goose` | Computes total SOCKS5 reply length for `atyp` and rejects non-zero `RSV` |
| `socks5_rep_to_error` | `net/tunnel_internal.goose` | Maps an RFC 1928 `REP` status byte to `Socks5Error` |
| `is_queue_empty` | `net/want_queue.goose` | Reports whether a `WantQueue` holds zero pending waiters |
| `pop_want` | `net/want_queue.goose` | Pops the front waiter from `head`, promoting `tail` when exhausted |
| `push_want` | `net/want_queue.goose` | Appends a `WantConn` entry to the `tail` slice |
| `wasm_epoll_add` | `net/wasm_loopback_internal.goose` | Registers a WASM loopback socket in a virtual epoll slot |
| `wasm_epoll_close` | `net/wasm_loopback_internal.goose` | Resets and frees a virtual WASM epoll slot |
| `wasm_epoll_create` | `net/wasm_loopback_internal.goose` | Allocates a virtual WASM epoll slot and returns its 1-based handle |
| `wasm_epoll_del` | `net/wasm_loopback_internal.goose` | Removes a WASM loopback socket from a virtual epoll slot |
| `wasm_epoll_mod` | `net/wasm_loopback_internal.goose` | Updates event mask and user data in a virtual WASM epoll slot |
| `wasm_epoll_wait` | `net/wasm_loopback_internal.goose` | Polls readiness events from registered WASM loopback sockets without blocking |
| `wasm_slot_valid` | `net/wasm_loopback_internal.goose` | Checks whether `fd` names an active WASM loopback socket slot |
| `wasm_tcp_accept` | `net/wasm_loopback_internal.goose` | Accepts a queued loopback connection from a WASM listener (`0` if empty) |
| `wasm_tcp_close` | `net/wasm_loopback_internal.goose` | Closes a WASM loopback socket and drains unaccepted child slots on listeners |
| `wasm_tcp_connect` | `net/wasm_loopback_internal.goose` | Connects to an active WASM loopback listener if backlog permits |
| `wasm_tcp_get_readable_bytes` | `net/wasm_loopback_internal.goose` | Returns readable byte count in a WASM socket ring |
| `wasm_tcp_getsockname_port` | `net/wasm_loopback_internal.goose` | Returns the local port bound to a WASM loopback socket |
| `wasm_tcp_listen` | `net/wasm_loopback_internal.goose` | Opens a virtual loopback listener on `host:port` (ephemeral if `port == 0`) |
| `wasm_tcp_recv` | `net/wasm_loopback_internal.goose` | Reads or peeks bytes from a WASM loopback socket receive ring |
| `wasm_tcp_send` | `net/wasm_loopback_internal.goose` | Writes bytes into the peer 16 KB WASM loopback ring (`-2` if full) |
| `wasm_tcp_set_nonblocking` | `net/wasm_loopback_internal.goose` | Sets the non-blocking flag on a WASM loopback socket |
| `wasm_tcp_shutdown` | `net/wasm_loopback_internal.goose` | Sets `write_shut` on a WASM loopback socket for `how` 1 or 2 |
| `fd_close` | `net/transport.goose` | Closes a native, virtual pipe, or tunnel file descriptor |
| `alloc_host_uring_tx_buf` | `net/io_host_internal.goose` | Pops a pooled 4 KiB `io_uring` TX slab index from `Host.uring_tx_free` |
| `release_host_uring_tx_buf` | `net/io_host_internal.goose` | Idempotently returns a slot's pooled `io_uring` TX slab index |
| `flush_uring_sqes` | `net/io_host_internal.goose` | Submits queued `Host.uring_sqes` batch entries to the kernel ring |
| `uring_submit_and_wait_cqes` | `net/driver/uring.goose` | Submits SQEs and waits for CQEs in a single `io_uring_enter` syscall |

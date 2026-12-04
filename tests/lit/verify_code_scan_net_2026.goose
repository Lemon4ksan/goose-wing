// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RUN: goose %s | %FileCheck %s
// Regression suite for GitHub Code Scanning alerts #138..#171 (net, drivers, async I/O).

import std;
import crypto from "SorinS/goose-crypto@v0.9.8";
import wing from "../..";

namespace core = wing_core;
namespace http = wing_http;
namespace goose_io = wing_io;
namespace net = wing_net;
namespace net_internal = wing_net_internal;

fn test_masque_isolation_connect_socks_proxy_proto() {
    // #139 & #140: MASQUE path capacity, injection, and proxy_url validation
    var p_tiny: u8[..20] = [];
    assert(!net::format_connect_udp_path(p_tiny, "example.com", 443));
    assert(p_tiny.len == 0);

    var p_inj: u8[..256] = [];
    assert(!net::format_connect_udp_path(p_inj, "evil.com/80?x=1", 443));
    assert(p_inj.len == 0);

    var p_v6: u8[..256] = [];
    assert(net::format_connect_udp_path(p_v6, "2001:db8::1", 443));
    assert(p_v6[..] == "/.well-known/masque/udp/2001%3Adb8%3A%3A1/443/");

    let bad_tun = net::new_connect_udp_tunnel("not a url", "example.com", 443);
    var m_hdrs = http::HeaderMap { .. };
    var m_path: u8[..256] = [];
    assert(!net::build_masque_connect_request(bad_tun, m_hdrs, m_path));

    // #141: CONNECT-UDP %3A host/port smuggling rejected unless valid IPv6
    var dec_host: u8[..256] = [];
    assert(!net_internal::decode_connect_udp_target_host("evil.com%3A8080", dec_host));
    assert(net_internal::decode_connect_udp_target_host("2001%3Adb8%3A%3A1", dec_host));
    assert(dec_host[..] == "2001:db8::1");

    // #142: NetworkIsolationKey fails closed on >256B or delimiter injection
    var long_site: u8[..300] = [];
    for _ in 270 { long_site.push('a'); }
    let nik_ovf = net::new_network_isolation_key(long_site[..], "https://b.test");
    assert(nik_ovf.overflowed && !nik_ovf.is_empty);
    assert(!net::network_isolation_key_equals(nik_ovf, nik_ovf));
    let nik_delim = net::new_network_isolation_key("https://a{b}.test", "https://c.test");
    assert(nik_delim.overflowed);
    var part_tiny: u8[..8] = [];
    let nik_ok = net::new_network_isolation_key("https://a.test", "https://b.test");
    assert(!net::format_partitioned_key(nik_ok, "base", part_tiny));
    assert(part_tiny.len == 0);

    // #143, #144, #145: HTTP CONNECT authority, non-empty out rollback, 2xx framing headers
    let _, _, ok_a1 = net::parse_authority_host_port("trusted.com@127.0.0.1:443", 443, net::PortRequirement.Required);
    assert(!ok_a1);
    let _, _, ok_a2 = net::parse_authority_host_port("evil.com/path:443", 443, net::PortRequirement.Required);
    assert(!ok_a2);
    let _, cport, ok_a3 = net::parse_authority_host_port("ok.example.com:443", 443, net::PortRequirement.Required);
    assert(ok_a3 && cport == 443);

    var conn_out: u8[..1024] = [];
    conn_out.append("KEEP");
    assert(!net::build_http_connect_request("bad\r\nhost", 443, "", "ua", conn_out));
    assert(conn_out[..] == "KEEP");

    let _, _, cerr = net_internal::parse_connect_response_block(
        "HTTP/1.1 200 Connection Established\r\nContent-Length: 5\r\n\r\n",
    );
    assert(cerr != net::ConnectTunnelError.None);

    // #146: SOCKS5 non-canonical IPv4 and scoped IPv6 rejected
    var s_tgt = net::SocksTarget { .. };
    var s5_pkt: u8[..64] = [];
    s5_pkt.push(10);
    s5_pkt.append("0x7f000001");
    s5_pkt.push(0);
    s5_pkt.push(80);
    assert(net_internal::decode_socks5_atyp_domain(s5_pkt[..], 0, s_tgt) != net::SocksParseStatus.Ok);

    // #147 & #148: PROXY v1 0x hex rejection & v2 duplicate SSL TLV rejection
    let _, ok_hx = net_internal::parse_hex_u16("0x1");
    assert(!ok_hx);
    let hx_ok, ok_hx2 = net_internal::parse_hex_u16("1a2b");
    assert(ok_hx2 && hx_ok == 0x1a2b);
    var p2_hdr = net::ProxyHeader { .. };
    var p2_off: i64 = 0;
    let dup_ssl: u8[16] = [
        0x20, 0x00, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x20, 0x00, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00,
    ];
    assert(!net_internal::parse_proxy_v2_tlvs(dup_ssl[..], p2_off, dup_ssl.len, p2_hdr));
    print("NET_PROTO_OK\n");
}

fn test_pool_tcp_retry_sockopt_eyeballs() {
    // #156, #157, #158: Pool overflowed keys, waiter handoff, source_exhausted
    var pool = net::new_stream_pool(16, 4);
    var long_host: u8[..300] = [];
    for _ in 270 { long_host.push('h'); }
    let bad_ep = net::new_origin_endpoint(long_host[..], 443);
    let bad_pk = net::PoolKey { origin_endpoint: bad_ep, .. };
    assert(bad_ep.overflowed);
    assert(net::register_connection(pool, bad_pk, net::NegotiatedProtocol.Http11, "127.0.0.1", 1, 1000) < 0);

    var c_exh = net::PooledConnection {
        conn_id:            1,
        active_allocations: 1,
        source_exhausted:   true,
        ..
    };
    assert(!net::is_connection_healthy(c_exh, 1000, false, 60000000000, 60000000000));
    assert(c_exh.no_new_exchanges);

    // #159, #160, #161, #162: BackPressure closed guard & tcp_recv cap
    var bp = net::BackPressure { closed: true, .. };
    var cork = core::new_cork_buffer();
    let w_sent, w_poll = net::async_socket_write(999, cork, bp, "abc");
    assert(w_sent == 0 && !w_poll);

    // #163: uniform_random wraps unsigned seed instead of latching at U64_MAX
    var seed: u64 = 0xFFFFFFFFFFFFFFF0;
    let r1 = net::uniform_random(seed, 0, 1000000);
    let s1 = seed;
    let r2 = net::uniform_random(seed, 0, 1000000);
    assert(s1 != 0xFFFFFFFFFFFFFFFF && seed != s1 && (r1 != r2 || seed != 0xFFFFFFFFFFFFFFFF));

    // #169: Happy Eyeballs reuses failed attempt slots past 4 failures
    var mgr = net::AttemptManager { .. };
    for _ in 6 {
        let ep = net::new_dns_candidate(net::AddressFamily.IPv6, "2001:db8::1", 443);
        let _ = mgr.pending_candidates.try_push(ep);
    }
    for _ in 4 {
        assert(net_internal::launch_next_candidate_attempt(mgr, 1000));
    }
    for i in mgr.attempts.len {
        mgr.attempts[i].state = net::AttemptState.Failed;
    }
    assert(net_internal::launch_next_candidate_attempt(mgr, 2000) && mgr.current_attempt_idx == 5);

    // #170: apply_socket_options rejects invalid fd
    let sopts = net_internal::SocketOptions { recv_buf_size: 65536, send_buf_size: 65536, .. };
    assert(!net_internal::apply_socket_options(-1, sopts));
    print("NET_POOL_TCP_OK\n");
}

fn test_drivers_accel_poller_goose_io_dst() {
    // #138 & #155: AF_XDP fill ring mask clamping & loopback generation check
    var xring = net_internal::XskRingState { mask: 127, prod_head: 120, cons_head: 120, .. };
    let addrs: u64[4] = [10, 20, 30, 40];
    let enq = net_internal::xsk_fill_ring_enqueue_burst(xring, addrs[..]);
    assert(enq == 4 && xring.entries[56] == 10);

    var xs1, xok1 = net_internal::af_xdp_open_loopback();
    assert(xok1);
    let xs1_copy = xs1;
    net_internal::af_xdp_close(xs1);
    var xs2, xok2 = net_internal::af_xdp_open_loopback();
    assert(xok2 && xs2.fd != xs1_copy.fd);
    net_internal::af_xdp_close(xs2);

    // #150: accel extended-slot generation rejects gen == 0 and bumped generations
    var accel = net::ReactorAccelRuntime { .. };
    let udata_ext = net::reactor_readiness_udata(accel, 2050);
    let slot_m, ok_m = net::filter_readiness_udata_gen(accel, udata_ext);
    assert(ok_m && slot_m == 2050);
    let _, ok_zero = net::filter_readiness_udata_gen(accel, 2050);
    assert(!ok_zero);
    net::reactor_reset_accel_slot(accel, 2050);
    let _, ok_stale = net::filter_readiness_udata_gen(accel, udata_ext);
    assert(!ok_stale);

    // #151, #153, #154: uring >i32::MAX guard, RIO >4GiB offset guard, DPDK port bounds
    var ustate = net_internal::RingQueueState { .. };
    var ucqes: net_internal::UringCqe[..32] = [];
    let big_sqe = net_internal::UringSqe { len: 3000000000, .. };
    assert(!net_internal::record_sqe_submission(ustate, big_sqe, ucqes));

    let big_rio = net_internal::RioBufferDescriptor { offset: 5000000000, length: 64, .. };
    assert(net_internal::rio_submit_send(1, big_rio, 1) == -1);

    var dpkt: u8[..64] = [];
    dpkt.append("hi");
    assert(!net_internal::dpdk_tx_packet_push(999, 0, dpkt[..]));

    // #165 & #166: flush_socket_writes returns -1 on invalid fd; stopped EventLoop rejects bind
    var wbuf: u8[..4096] = [];
    wbuf.append("payload");
    assert(net_internal::flush_socket_writes(-1, wbuf) == -1 && wbuf.len == 7);

    var el_cfg = net_internal::auto_transport_driver_config();
    var el = net::new_event_loop(el_cfg);
    net::close_event_loop(el);
    assert(!net::bind_connection(el, 10, 7001, core::PollInterest.Read));

    // #168: pool_free_run 3-way coalescing merges left + middle + right
    var hl = goose_io::HostLoop { .. };
    hl.out_free_runs.push(goose_io::FreeByteRun { off: 0, cap: 64 });
    hl.out_free_runs.push(goose_io::FreeByteRun { off: 128, cap: 64 });
    goose_io::pool_free_run(hl, 64, 64);
    assert(hl.out_free_runs.len == 1 && hl.out_free_runs[0].off == 0 && hl.out_free_runs[0].cap == 192);

    // #171: VirtualPipeSlot generation advances on close/reopen
    let p1, ok_p1 = net::alloc_virtual_pipe_slot();
    assert(ok_p1);
    let gen1 = net::g_virtual_pipes[p1 as i64].generation;
    net::free_virtual_pipe_slot(p1);
    let p2, ok_p2 = net::alloc_virtual_pipe_slot();
    assert(ok_p2 && p2 == p1 && net::g_virtual_pipes[p2 as i64].generation != gen1);
    net::free_virtual_pipe_slot(p2);
    print("NET_DRIVER_IO_OK\n");
}

fn main() {
    test_masque_isolation_connect_socks_proxy_proto();
    test_pool_tcp_retry_sockopt_eyeballs();
    test_drivers_accel_poller_goose_io_dst();
}

// CHECK: NET_PROTO_OK
// CHECK: NET_POOL_TCP_OK
// CHECK: NET_DRIVER_IO_OK

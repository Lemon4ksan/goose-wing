// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Regression suite for net/ code-scanning security alerts (#358-#364).
//
// RUN: goose build -o %t.exe %s
// RUN: %t.exe
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace core = wing_core;
namespace http = wing_http;
namespace net = wing_net;
namespace net_internal = wing_net_internal;

struct HostScanEventRecorder {
    eof_count:    i32                 = 0,
    closed_count: i32                 = 0,
    write_count:  i32                 = 0,
    last_ev_kind: core::LinkEventKind = core::LinkEventKind.Data,
    close_on_eof: bool                = false,
}

fn wing_core::on_link_event(
    drv:  HostScanEventRecorder&,
    host: net::Host&,
    ev:   const core::LinkEvent&,
) {
    drv.last_ev_kind = ev.kind;
    if ev.kind == core::LinkEventKind.Eof {
        drv.eof_count += 1;
        if drv.close_on_eof {
            let _ = net::link_close(host, ev.link);
        }
    } else if ev.kind == core::LinkEventKind.Closed {
        drv.closed_count += 1;
    } else if ev.kind == core::LinkEventKind.Writable {
        drv.write_count += 1;
    }
}

// #358: sanitize_tunnel_headers_for_origin preserves non-hop-by-hop headers and multi-value chains
fn test_alert_358_sanitize_tunnel_headers(t: lit::T&) {
    t.run("No hop-by-hop headers leaves Host/Cookie/Authorization/multi-value intact") { sub =>
        var hdrs = http::HeaderMap { .. };
        sub.assert_true(http::append_header(hdrs, "Host", "api.example.com"), "append Host");
        sub.assert_true(http::append_header(hdrs, "Cookie", "sid=abc"), "append Cookie 1");
        sub.assert_true(http::append_header(hdrs, "Cookie", "theme=dark"), "append Cookie 2");
        sub.assert_true(http::append_header(hdrs, "Authorization", "Bearer tok123"), "append Auth");
        sub.assert_true(http::append_header(hdrs, "X-Multi", "v1"), "append X-Multi 1");
        sub.assert_true(http::append_header(hdrs, "X-Multi", "v2"), "append X-Multi 2");
        http::set_header(hdrs, "Host", "api.example.org");

        net::sanitize_tunnel_headers_for_origin(hdrs);

        sub.assert_eq(http::get_header(hdrs, "Host"), "api.example.org", "Host intact after sanitize");
        sub.assert_eq(http::get_header(hdrs, "Authorization"), "Bearer tok123", "Authorization intact");
        sub.assert_true(http::has_header(hdrs, "Cookie"), "Cookie present");
        var wire: u8[>..] = [];
        http::serialize_headers(hdrs, wire);
        sub.assert_true(goose_core::contains(wire[..], "Host: api.example.org\r\n"), "serialized Host");
        sub.assert_true(goose_core::contains(wire[..], "Cookie: sid=abc; theme=dark\r\n") || goose_core::contains(wire[..], "Cookie: sid=abc, theme=dark\r\n"), "serialized multi Cookie");
        sub.assert_true(goose_core::contains(wire[..], "X-Multi: v1, v2\r\n"), "serialized multi-value X-Multi chain");
    };

    t.run("Strips Proxy-Authorization and dynamic Connection tokens while compacting kept entries") { sub =>
        var hdrs = http::HeaderMap { .. };
        sub.assert_true(http::append_header(hdrs, "Proxy-Authorization", "Basic c2VjcmV0"), "append Proxy-Auth");
        sub.assert_true(http::append_header(hdrs, "Host", "origin.example.com"), "append Host");
        sub.assert_true(http::append_header(hdrs, "Connection", "X-Hop-Only, Host"), "append Connection");
        sub.assert_true(http::append_header(hdrs, "X-Hop-Only", "secret-hop"), "append X-Hop-Only");
        sub.assert_true(http::append_header(hdrs, "X-Keep", "a"), "append X-Keep 1");
        sub.assert_true(http::append_header(hdrs, "X-Keep", "b"), "append X-Keep 2");

        net::sanitize_tunnel_headers_for_origin(hdrs);

        sub.assert_false(http::has_header(hdrs, "Proxy-Authorization"), "Proxy-Authorization stripped");
        sub.assert_false(http::has_header(hdrs, "Connection"), "Connection stripped");
        sub.assert_false(http::has_header(hdrs, "X-Hop-Only"), "dynamic hop-by-hop header stripped");
        sub.assert_eq(http::get_header(hdrs, "Host"), "origin.example.com", "protected Host preserved");
        var wire: u8[>..] = [];
        http::serialize_headers(hdrs, wire);
        sub.assert_true(goose_core::contains(wire[..], "X-Keep: a, b\r\n"), "multi-value X-Keep chain rebuilt");
    };
}

// #359: handle_readiness_slot_event closes/deregisters POLL_HANGUP with want_write when POLL_WRITE is absent
fn test_alert_359_host_hangup_want_write_no_spin(t: lit::T&) {
    let cfg = net_internal::TransportDriverConfig {
        active_kind: net_internal::TransportDriverKind.Standard,
        is_probed:   true,
        ..
    };

    t.run("rx_paused + want_write + POLL_HANGUP without POLL_WRITE closes and deregisters slot") { sub =>
        let lis = net::tcp_listen("127.0.0.1", 0, 8);
        sub.assert_gt(lis, 0, "listener open");
        defer net::tcp_close(lis);
        let port = net::tcp_getsockname_port(lis);

        let cli = net::tcp_connect("127.0.0.1", port, 2000);
        sub.assert_gt(cli, 0, "client connected");
        defer net::tcp_close(cli);
        let srv = net::tcp_accept(lis, 2000);
        sub.assert_gt(srv, 0, "server accepted");

        var host = net::new_host(cfg);
        defer net::close_host(host);
        let slot = net_internal::alloc_host_slot(host, core::IO_OWNER_USER_START, 77, net_internal::LinkKind.Tcp);
        sub.assert_true(slot >= 0, "allocated host slot");
        host.links[slot].fd = srv;
        host.links[slot].state = net_internal::LinkSlotState.Open;
        host.links[slot].rx_paused = true;
        host.links[slot].want_write = true;
        net_internal::sync_slot_interest(host, slot);
        sub.assert_true(host.links[slot].in_epfd && host.epfd_count == 1, "slot registered in epfd");

        var drv = HostScanEventRecorder { .. };
        var arg_a = net_internal::UnusedHostArg {};
        var arg_b = net_internal::UnusedHostArg {};
        var scratch: u8[>..] = [];
        var count:   i32     = 0;
        let gen = host.links[slot].gen;

        net_internal::handle_readiness_slot_event(
            host, drv, arg_a, arg_b, scratch, slot, gen, core::POLL_HANGUP, count,
        );

        sub.assert_eq(drv.eof_count, 1, "emits Eof");
        sub.assert_eq(drv.closed_count, 1, "closes slot when want_write cannot make progress");
        sub.assert_false(host.links[slot].in_epfd, "deregistered from epfd");
        sub.assert_eq(host.epfd_count, 0 as i64, "epfd_count decremented to 0");
        sub.assert_false(host.links[slot].in_use, "slot freed");
    };

    t.run("eof_received + want_write + repeated POLL_HANGUP without POLL_WRITE closes cleanly") { sub =>
        let lis = net::tcp_listen("127.0.0.1", 0, 8);
        sub.assert_gt(lis, 0, "listener open");
        defer net::tcp_close(lis);
        let port = net::tcp_getsockname_port(lis);

        let cli = net::tcp_connect("127.0.0.1", port, 2000);
        sub.assert_gt(cli, 0, "client connected");
        defer net::tcp_close(cli);
        let srv = net::tcp_accept(lis, 2000);
        sub.assert_gt(srv, 0, "server accepted");

        var host = net::new_host(cfg);
        defer net::close_host(host);
        let slot = net_internal::alloc_host_slot(host, core::IO_OWNER_USER_START, 78, net_internal::LinkKind.Tcp);
        sub.assert_true(slot >= 0, "allocated host slot");
        host.links[slot].fd = srv;
        host.links[slot].state = net_internal::LinkSlotState.Open;
        host.links[slot].eof_received = true;
        host.links[slot].want_write = true;
        net_internal::sync_slot_interest(host, slot);
        sub.assert_true(host.links[slot].in_epfd && host.epfd_count == 1, "slot registered in epfd");

        var drv = HostScanEventRecorder { .. };
        var arg_a = net_internal::UnusedHostArg {};
        var arg_b = net_internal::UnusedHostArg {};
        var scratch: u8[>..] = [];
        var count:   i32     = 0;
        let gen = host.links[slot].gen;

        net_internal::handle_readiness_slot_event(
            host, drv, arg_a, arg_b, scratch, slot, gen, core::POLL_HANGUP, count,
        );

        sub.assert_eq(drv.closed_count, 1, "emits Closed instead of spinning");
        sub.assert_false(host.links[slot].in_epfd, "deregistered from epfd");
        sub.assert_eq(host.epfd_count, 0 as i64, "epfd_count decremented to 0");
    };

    t.run("rx_paused without want_write keeps slot open after Eof and removes from epfd") { sub =>
        let lis = net::tcp_listen("127.0.0.1", 0, 8);
        sub.assert_gt(lis, 0, "listener open");
        defer net::tcp_close(lis);
        let port = net::tcp_getsockname_port(lis);

        let cli = net::tcp_connect("127.0.0.1", port, 2000);
        sub.assert_gt(cli, 0, "client connected");
        defer net::tcp_close(cli);
        let srv = net::tcp_accept(lis, 2000);
        sub.assert_gt(srv, 0, "server accepted");

        var host = net::new_host(cfg);
        defer net::close_host(host);
        let slot = net_internal::alloc_host_slot(host, core::IO_OWNER_USER_START, 79, net_internal::LinkKind.Tcp);
        sub.assert_true(slot >= 0, "allocated host slot");
        host.links[slot].fd = srv;
        host.links[slot].state = net_internal::LinkSlotState.Open;
        host.links[slot].rx_paused = true;
        net_internal::sync_slot_interest(host, slot);

        var drv = HostScanEventRecorder { .. };
        var arg_a = net_internal::UnusedHostArg {};
        var arg_b = net_internal::UnusedHostArg {};
        var scratch: u8[>..] = [];
        var count:   i32     = 0;
        let gen = host.links[slot].gen;

        net_internal::handle_readiness_slot_event(
            host, drv, arg_a, arg_b, scratch, slot, gen, core::POLL_HANGUP, count,
        );

        sub.assert_eq(drv.eof_count, 1, "emits Eof");
        sub.assert_eq(drv.closed_count, 0, "does not close when want_write is false");
        sub.assert_true(host.links[slot].in_use && host.links[slot].eof_received, "slot remains open with eof");
        sub.assert_false(host.links[slot].in_epfd, "epfd interest removed cleanly");
        net_internal::release_host_slot(host, slot);
    };
}

// #360: handle_closing_uring_cqe closes accepted socket FDs arriving during listener close
fn test_alert_360_closing_uring_accept_closes_fd(t: lit::T&) {
    t.run("Closing listener slot closes cqe.res socket FD on both F_MORE and final ACCEPT CQEs") { sub =>
        let lis = net::tcp_listen("127.0.0.1", 0, 8);
        sub.assert_gt(lis, 0, "listener open");
        defer net::tcp_close(lis);
        let port = net::tcp_getsockname_port(lis);

        let cli1 = net::tcp_connect("127.0.0.1", port, 2000);
        sub.assert_gt(cli1, 0, "client 1 connected");
        defer net::tcp_close(cli1);
        let accepted1 = net::tcp_accept(lis, 2000);
        sub.assert_gt(accepted1, 0, "accepted socket 1 valid");
        sub.assert_gt(net::tcp_getsockname_port(accepted1) as i64, 0, "accepted1 live before closing CQE");

        let cli2 = net::tcp_connect("127.0.0.1", port, 2000);
        sub.assert_gt(cli2, 0, "client 2 connected");
        defer net::tcp_close(cli2);
        let accepted2 = net::tcp_accept(lis, 2000);
        sub.assert_gt(accepted2, 0, "accepted socket 2 valid");
        sub.assert_gt(net::tcp_getsockname_port(accepted2) as i64, 0, "accepted2 live before final CQE");

        let cfg = net_internal::TransportDriverConfig {
            active_kind: net_internal::TransportDriverKind.Standard,
            is_probed:   true,
            ..
        };
        var host = net::new_host(cfg);
        defer net::close_host(host);
        let slot = net_internal::alloc_host_slot(host, core::IO_OWNER_USER_START, 80, net_internal::LinkKind.Tcp);
        sub.assert_true(slot >= 0, "allocated slot");
        let gen = host.links[slot].gen;
        host.links[slot].in_use = false;
        host.links[slot].state = net_internal::LinkSlotState.Closing;
        host.links[slot].accept_armed = true;

        var drv = HostScanEventRecorder { .. };
        var arg_a = net_internal::UnusedHostArg {};
        var arg_b = net_internal::UnusedHostArg {};
        var scratch: u8[>..] = [];
        var count:   i32     = 0;
        let tag = net_internal::host_uring_tag(net_internal::HOST_URING_OP_ACCEPT, gen, slot);

        // Intermediate multishot CQE (F_MORE set) arriving after listener close
        let cqe_more = net_internal::UringCqe {
            user_data: tag,
            res:       accepted1 as i32,
            flags:     net_internal::URING_CQE_F_MORE,
        };
        net_internal::dispatch_uring_cqe(host, drv, arg_a, arg_b, scratch, cqe_more, count);
        sub.assert_eq(net::tcp_getsockname_port(accepted1), 0 as u16, "accepted1 FD closed on F_MORE CQE");
        sub.assert_false(net::tcp_set_nodelay(accepted1, true), "accepted1 handle invalid after close");
        sub.assert_true(host.links[slot].accept_armed, "accept_armed stays true while F_MORE set");

        // Final CQE (F_MORE clear) arriving for closing listener
        let cqe_final = net_internal::UringCqe {
            user_data: tag,
            res:       accepted2 as i32,
            flags:     0,
        };
        net_internal::dispatch_uring_cqe(host, drv, arg_a, arg_b, scratch, cqe_final, count);
        sub.assert_eq(net::tcp_getsockname_port(accepted2), 0 as u16, "accepted2 FD closed on final CQE");
        sub.assert_false(net::tcp_set_nodelay(accepted2, true), "accepted2 handle invalid after close");
        sub.assert_true(host.links[slot].state == net_internal::LinkSlotState.Free, "closing slot finalized");
    };
}

// #361: poller_collect_kqueue_events clears p.kqueue_changes even when kqueue_poll_slice returns n < 0
fn test_alert_361_poller_kqueue_clears_changes_on_error(t: lit::T&) {
    t.run("Failed kqueue_poll_slice (n < 0) clears kqueue_changes instead of retaining failing changelist") { sub =>
        let cfg = net_internal::TransportDriverConfig {
            active_kind: net_internal::TransportDriverKind.Standard,
            is_probed:   true,
            ..
        };
        var p = net::new_poller(cfg);
        defer net::close_poller(p);

        p.kqueue_fd = -1;
        sub.assert_true(p.kqueue_changes.try_push(net_internal::Kevent { ident: 101, udata: 1, .. }), "push kev 1");
        sub.assert_true(p.kqueue_changes.try_push(net_internal::Kevent { ident: 102, udata: 2, .. }), "push kev 2");
        sub.assert_eq(p.kqueue_changes.len, 2 as i64, "2 changes queued before poll");

        var out_events: core::PollReadyEvent[..64] = [];
        net_internal::poller_collect_kqueue_events(p, 0, out_events);

        sub.assert_eq(p.kqueue_changes.len, 0 as i64, "kqueue_changes cleared even when kqueue_poll_slice < 0");
        sub.assert_eq(out_events.len, 0 as i64, "no events emitted on negative return");
    };
}

// #362: reactor_bind_slot_backend returns false when Kqueue/epfd registration is skipped or fails
fn test_alert_362_reactor_bind_slot_backend_fail_closed(t: lit::T&) {
    t.run("Returns false when epfd < 0, ep_udata == 0, or epoll_add rejects client_fd") { sub =>
        let lis = net::tcp_listen("127.0.0.1", 0, 8);
        sub.assert_gt(lis, 0, "listener open");
        defer net::tcp_close(lis);

        var accel_no_epfd = net::ReactorAccelRuntime { mode: net::ReactorAccelMode.PollFallback, epfd: -1, .. };
        sub.assert_false(net::reactor_bind_slot_backend(accel_no_epfd, 0, lis), "epfd < 0 returns false");
        sub.assert_false(net::reactor_bind_slot_backend(accel_no_epfd, 0, -1), "epfd < 0 with bad fd returns false");

        let ep = net::epoll_create();
        sub.assert_true(ep >= 0, "epoll handle created");
        defer net::epoll_close(ep);

        var accel_ep = net::ReactorAccelRuntime { mode: net::ReactorAccelMode.PollFallback, epfd: ep, .. };
        sub.assert_false(net::reactor_bind_slot_backend(accel_ep, 0, -1), "invalid client_fd returns false");
        sub.assert_eq(accel_ep.epfd_registered_count, 0, "failed epoll_add leaves registered count at 0");

        let oob_slot = net::REACTOR_ACCEL_SLOTS + net::REACTOR_EXT_GEN_SLOTS;
        sub.assert_false(net::reactor_bind_slot_backend(accel_ep, oob_slot, lis), "ep_udata == 0 returns false");
        sub.assert_eq(accel_ep.epfd_registered_count, 0, "ep_udata == 0 leaves registered count at 0");

        sub.assert_true(net::reactor_bind_slot_backend(accel_ep, 0, lis), "valid fd and slot returns true");
        sub.assert_eq(accel_ep.epfd_registered_count, 1, "registered count incremented on success");
    };

    t.run("Kqueue mode returns false on udata == 0, invalid client_fd, or flush error") { sub =>
        var accel_kq = net::ReactorAccelRuntime { mode: net::ReactorAccelMode.Kqueue, kq_fd: 999999, .. };
        let oob_slot = net::REACTOR_ACCEL_SLOTS + net::REACTOR_EXT_GEN_SLOTS;
        sub.assert_false(net::reactor_bind_slot_backend(accel_kq, oob_slot, 10), "Kqueue udata == 0 returns false");
        sub.assert_false(net::reactor_bind_slot_backend(accel_kq, 0, -1), "Kqueue client_fd <= 0 returns false");

        for i in 16 {
            net::reactor_queue_kq_change(accel_kq, 100 + i, net_internal::EV_ADD, (i + 1) as u64);
        }
        sub.assert_false(net::reactor_bind_slot_backend(accel_kq, 0, 200), "Kqueue flush failure returns false");
        sub.assert_true(accel_kq.kq_flush_err, "kq_flush_err recorded");
    };
}

// #363: tcp_sendv_multi clamps multi-chunk partial and total writes safely without unchecked narrowing
fn test_alert_363_tcp_sendv_multi(t: lit::T&) {
    t.run("Multi-chunk tcp_sendv sends full scatter-gather payload and drains IoVecArray") { sub =>
        let lis = net::tcp_listen("127.0.0.1", 0, 8);
        sub.assert_gt(lis, 0, "listener open");
        defer net::tcp_close(lis);
        let port = net::tcp_getsockname_port(lis);

        let cli = net::tcp_connect("127.0.0.1", port, 2000);
        sub.assert_gt(cli, 0, "client connected");
        defer net::tcp_close(cli);
        let srv = net::tcp_accept(lis, 2000);
        sub.assert_gt(srv, 0, "server accepted");
        defer net::tcp_close(srv);

        var arr = core::new_iovec_array();
        sub.assert_true(arr.iovec_push("HEAD-") && arr.iovec_push("BODY-") && arr.iovec_push("TAIL"), "push 3 iovecs");
        let sent = net::tcp_sendv(cli, arr);
        sub.assert_eq(sent, 14, "tcp_sendv sent all 14 bytes");
        sub.assert_true(arr.iovec_is_empty(), "IoVecArray drained");

        var rx_buf: u8[..64] = [];
        let recvd = net::tcp_recv(srv, rx_buf, 64, 2000);
        sub.assert_eq(recvd, 14, "server received all 14 bytes");
        sub.assert_eq(rx_buf[..], "HEAD-BODY-TAIL", "payload reassembled intact");
    };

    t.run("tcp_sendv_multi on closed socket after partial/failed write does not corrupt total") { sub =>
        var arr = core::new_iovec_array();
        sub.assert_true(arr.iovec_push("ONE") && arr.iovec_push("TWO") && arr.iovec_push("THREE"), "push 3 iovecs");
        let res = net_internal::tcp_sendv_multi(-1, arr);
        sub.assert_eq(res, 0, "invalid fd returns 0 without advancing IoVecArray");
        sub.assert_false(arr.iovec_is_empty(), "IoVecArray preserved on no progress");
    };
}

// #364: matches_san_pattern and can_coalesce_h2_connection reject IPv4/IPv6 literals before exact SAN match
fn test_alert_364_san_rejects_ip_literals_before_exact_match(t: lit::T&) {
    t.run("matches_san_pattern rejects IPv4 and IPv6 literals even on exact string match") { sub =>
        sub.assert_false(net::matches_san_pattern("127.0.0.1", "127.0.0.1"), "IPv4 literal exact match rejected");
        sub.assert_false(net::matches_san_pattern("127.0.0.1", "127.0.0.1."), "IPv4 literal trailing-dot rejected");
        sub.assert_false(net::matches_san_pattern("93.184.216.34", "93.184.216.34"), "public IPv4 literal rejected");
        sub.assert_false(net::matches_san_pattern("::1", "::1"), "bare IPv6 literal exact match rejected");
        sub.assert_false(net::matches_san_pattern("[::1]", "[::1]"), "bracketed IPv6 literal rejected");
        sub.assert_false(net::matches_san_pattern("2001:db8::1", "2001:db8::1"), "IPv6 literal rejected");
        sub.assert_false(net::matches_san_pattern("[2001:db8::1]", "[2001:db8::1]"), "bracketed IPv6 rejected");
        sub.assert_false(net::matches_san_pattern("*.168.1.1", "192.168.1.1"), "wildcard IPv4 rejected");
        sub.assert_false(net::matches_san_pattern("example.com", "example.com\x00.evil"), "embedded NUL rejected");
        sub.assert_true(net::matches_san_pattern("example.com", "EXAMPLE.COM"), "exact DNS SAN still matches");
        sub.assert_true(net::matches_san_pattern("*.example.com", "api.example.com"), "wildcard DNS SAN still matches");
    };

    t.run("can_coalesce_h2_connection blocks IP-literal origin coalescing onto dNSName SAN") { sub =>
        let nak = net::new_network_anonymization_key("https://example.com");
        let chain = net::new_direct_proxy_chain();
        let pol = net::TlsAndDnsPolicy { .. };
        let key_host = net::new_pool_key(net::PoolScheme.Https, "example.com", 443, chain, nak, pol);

        var conn = net::PooledConnection {
            conn_id:                1,
            key:                    key_host,
            protocol:               net::NegotiatedProtocol.Http2,
            max_concurrent_streams: 100,
            cert_valid:             true,
            ..
        };
        sub.assert_true(conn.resolved_ip.try_set("93.184.216.34"), "set resolved_ip");
        var san_ip4: u8[..128] = [];
        sub.assert_true(san_ip4.try_set("93.184.216.34"), "set IPv4 string in dNSName slot");
        sub.assert_true(conn.san_hosts.try_push(san_ip4), "push IPv4 dNSName");
        var san_ip6: u8[..128] = [];
        sub.assert_true(san_ip6.try_set("[2001:db8::1]"), "set IPv6 string in dNSName slot");
        sub.assert_true(conn.san_hosts.try_push(san_ip6), "push IPv6 dNSName");
        var san_dns: u8[..128] = [];
        sub.assert_true(san_dns.try_set("api.example.com"), "set DNS SAN");
        sub.assert_true(conn.san_hosts.try_push(san_dns), "push DNS SAN");

        let key_ip4 = net::new_pool_key(net::PoolScheme.Https, "93.184.216.34", 443, chain, nak, pol);
        let ok_v4, neg_v4 = net::can_coalesce_h2_connection(conn, key_ip4, "93.184.216.34");
        sub.assert_false(ok_v4, "IPv4-literal origin must NOT coalesce via dNSName SAN");
        sub.assert_true(neg_v4, "records negative IP coalescing outcome for IPv4");

        let key_ip6 = net::new_pool_key(net::PoolScheme.Https, "[2001:db8::1]", 443, chain, nak, pol);
        let ok_v6, neg_v6 = net::can_coalesce_h2_connection(conn, key_ip6, "93.184.216.34");
        sub.assert_false(ok_v6, "IPv6-literal origin must NOT coalesce via dNSName SAN");
        sub.assert_true(neg_v6, "records negative IP coalescing outcome for IPv6");

        let key_dns = net::new_pool_key(net::PoolScheme.Https, "api.example.com", 443, chain, nak, pol);
        let ok_dns, neg_dns = net::can_coalesce_h2_connection(conn, key_dns, "93.184.216.34");
        sub.assert_true(ok_dns && !neg_dns, "DNS origin matching dNSName SAN still coalesces");
    };
}

fn main() {
    let _ = net::tcp_init();
    var runner = lit::new_runner("Net Security Scan Regression Suite", lit::Verbosity.Verbose);

    lit::run_case(runner, "#358 sanitize_tunnel_headers_for_origin compaction", test_alert_358_sanitize_tunnel_headers);
    lit::run_case(runner, "#359 POLL_HANGUP with want_write no spin-loop", test_alert_359_host_hangup_want_write_no_spin);
    lit::run_case(runner, "#360 closing io_uring accept CQE closes leaked fd", test_alert_360_closing_uring_accept_closes_fd);
    lit::run_case(runner, "#361 poller_collect_kqueue_events clears changes on err", test_alert_361_poller_kqueue_clears_changes_on_error);
    lit::run_case(runner, "#362 reactor_bind_slot_backend fails closed", test_alert_362_reactor_bind_slot_backend_fail_closed);
    lit::run_case(runner, "#363 tcp_sendv_multi partial write safety", test_alert_363_tcp_sendv_multi);
    lit::run_case(runner, "#364 matches_san_pattern rejects IP literals", test_alert_364_san_rejects_ip_literals_before_exact_match);

    let ok = lit::finish(runner);
    assert(ok);
}

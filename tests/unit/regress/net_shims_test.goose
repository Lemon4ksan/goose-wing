// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Regression verification suite for net/ & shim/ uncut implementations.
//
// RUN: goose build -o %t.exe %s
// RUN: %t.exe
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace core = wing_core;
namespace io = wing_io;
namespace net = wing_net;
namespace net_internal = wing_net_internal;
namespace rfc = wing_rfc;

fn test_task1_probes_and_l2(t: lit::T&) {
    t.run("DPDK probe fail-closed and explicit loopback opt-in") { sub =>
        let probe = net_internal::probe_transport_driver_for_platform(
            net_internal::TransportDriverKind.Dpdk,
            net_internal::TargetPlatform.Linux,
        );
        if net_internal::detect_target_platform() == net_internal::TargetPlatform.Linux {
            sub.assert_false(probe.available, "DPDK probe fails closed without WING_ENABLE_DPDK");
            sub.assert_eq(probe.error_code, net_internal::ERR_ENOSYS, "DPDK probe returns -ENOSYS");
        } else {
            sub.assert_true(probe.available, "Synthetic Linux DPDK probe reports available on non-Linux host");
            sub.assert_eq(probe.error_code, net_internal::ERR_SUCCESS, "Synthetic Linux DPDK probe reports ERR_SUCCESS");
        }

        var dev_denied = net_internal::DpdkDevice { .. };
        let cfg_denied = net_internal::DpdkPortConfig { .. };
        let rc_denied = net_internal::dpdk_init_port(dev_denied, cfg_denied);
        sub.assert_eq(rc_denied, net_internal::ERR_ENOSYS, "DPDK port rejects implicit loopback");

        var dev_opt = net_internal::DpdkDevice { .. };
        let cfg_opt = net_internal::DpdkPortConfig { allow_loopback: true, .. };
        let rc_opt = net_internal::dpdk_init_port(dev_opt, cfg_opt);
        sub.assert_eq(rc_opt, 0, "DPDK port succeeds when allow_loopback=true");
        let opt_pool = net_internal::dpdk_create_mempool(64);
        sub.assert_true(opt_pool.is_created, "DPDK mempool created");
        sub.assert_eq(opt_pool.n_elements as i32, 64, "Mempool element count matches");
    };

    t.run("SmartNIC Windows ENOSYS and ChaCha20Poly1305 cipher") { sub =>
        let win_probe = net_internal::probe_transport_driver_for_platform(
            net_internal::TransportDriverKind.SmartNicOffload,
            net_internal::TargetPlatform.Windows,
        );
        sub.assert_false(win_probe.available, "SmartNIC unavailable on Windows");
        sub.assert_eq(win_probe.error_code, net_internal::ERR_ENOSYS, "SmartNIC Windows returns -ENOSYS");
        sub.assert_eq(
            net_internal::TLS_CIPHER_CHACHA20_POLY1305_ID as i32,
            54,
            "ChaCha20Poly1305 suite constant",
        );
    };

    t.run("L2 802.1Q VLAN, ARP, and ICMP codecs") { sub =>
        let src_mac: const u8[6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let dst_mac: const u8[6] = [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
        let src_ip:  const u8[4] = [10, 0, 0, 1];
        let dst_ip:  const u8[4] = [10, 0, 0, 2];

        var vlan_frame: u8[..2048] = [];
        var src_ep = net_internal::L2UdpEndpoint { mac: src_mac, port: 1234, .. };
        src_ep.ip[..4].copy_from(src_ip[..]);
        var dst_ep = net_internal::L2UdpEndpoint { mac: dst_mac, port: 5678, .. };
        dst_ep.ip[..4].copy_from(dst_ip[..]);
        sub.assert_true(
            net_internal::encode_l2_udp_vlan_frame(src_ep, dst_ep, 100, 3, "vlan-ok", 1, vlan_frame),
            "VLAN UDP frame encodes",
        );
        let parsed_udp, ok_udp = net_internal::decode_l2_udp_frame(vlan_frame[..]);
        sub.assert_true(ok_udp, "VLAN UDP frame decodes");
        sub.assert_true(parsed_udp.has_vlan, "VLAN tag detected");
        sub.assert_eq(parsed_udp.vlan_id as i32, 100, "VLAN ID preserved");
        let p_end = parsed_udp.payload_offset + parsed_udp.payload_len;
        sub.assert_bytes_eq(
            vlan_frame[parsed_udp.payload_offset..p_end],
            "vlan-ok",
            "VLAN UDP payload preserved",
        );

        let arp_pkt = net_internal::L2ArpPacket {
            op:         1,
            sender_mac: src_mac,
            sender_ip:  src_ip,
            target_mac: [0; 6],
            target_ip:  dst_ip,
        };
        var arp_wire: u8[..2048] = [];
        sub.assert_true(net_internal::encode_l2_arp_frame(dst_mac, src_mac, arp_pkt, arp_wire), "ARP encodes");
        let arp_dec, ok_arp = net_internal::decode_l2_arp_frame(arp_wire[..]);
        sub.assert_true(ok_arp, "ARP decodes");
        sub.assert_eq(arp_dec.op as i32, 1, "ARP opcode matches");

        let icmp_pkt = net_internal::L2IcmpPacket {
            icmp_type:  8,
            icmp_code:  0,
            identifier: 42,
            sequence:   7,
            ..
        };
        var icmp_wire: u8[..2048] = [];
        sub.assert_true(
            net_internal::encode_l2_icmp_frame(src_ep, dst_ep, icmp_pkt, "ping", 2, icmp_wire),
            "ICMP encodes",
        );
        let icmp_dec, ok_icmp = net_internal::decode_l2_icmp_frame(icmp_wire[..]);
        sub.assert_true(ok_icmp, "ICMP decodes");
        sub.assert_eq(icmp_dec.identifier as i32, 42, "ICMP id preserved");
        let i_end = icmp_dec.payload_offset + icmp_dec.payload_len;
        sub.assert_bytes_eq(
            icmp_wire[icmp_dec.payload_offset..i_end],
            "ping",
            "ICMP payload preserved",
        );

        let bad_xsk = net_internal::AfXdpSocket { .. };
        var addrs:      u64[2]                      = [0, 64];
        var descs:      net_internal::XdpDesc[2]    = [net_internal::XdpDesc { .. }; 2];
        var rx_descs:   net_internal::XdpDesc[..64] = [];
        var comp_addrs: u64[..64]                   = [];
        sub.assert_true(
            net_internal::af_xdp_fill_push_batch(bad_xsk, addrs[..]) <= 0,
            "AF_XDP batch fill rejects unbound sock",
        );
        sub.assert_true(
            net_internal::af_xdp_tx_submit_batch(bad_xsk, descs[..]) <= 0,
            "AF_XDP batch tx rejects unbound sock",
        );
        sub.assert_eq(
            net_internal::af_xdp_rx_poll_batch(bad_xsk, rx_descs) as i32,
            0,
            "AF_XDP batch rx rejects unbound sock",
        );
        sub.assert_eq(
            net_internal::af_xdp_complete_pop_batch(bad_xsk, comp_addrs) as i32,
            0,
            "AF_XDP batch comp rejects unbound sock",
        );
    };
}

fn test_task2_uring_spsc_epoll_udp(t: lit::T&) {
    t.run("io_uring explicit virtual flag and multishot recv SQE") { sub =>
        var ring_state = net_internal::new_ring_queue_state(8);
        sub.assert_false(ring_state.allow_virtual, "io_uring virtual state disabled without allow_virtual");

        var sqe = net_internal::UringSqe { .. };
        net_internal::uring_prep_recv(sqe, 9, 0x1234, 64, 77, true, 12);
        sub.assert_eq(sqe.addr, 0, "multishot recv clears addr");
        sub.assert_eq(sqe.len, 0, "multishot recv clears len");
        sub.assert_eq(sqe.buf_index as i32, 12, "multishot recv sets buf_group");

        var sqes: net_internal::UringSqe[1]    = [sqe];
        var cqes: net_internal::UringCqe[..32] = [];
        sub.assert_eq(
            net_internal::uring_submit_batch(ring_state, sqes[..], cqes),
            -38,
            "io_uring virtual SQE submission rejected without allow_virtual",
        );

        var reg_fds: i32[2] = [3, 4];
        sub.assert_true(
            net_internal::uring_register_files(-1, reg_fds[..]) < 0,
            "uring_register_files rejects invalid ring",
        );
        sub.assert_true(
            net_internal::uring_unregister_files(-1) < 0,
            "uring_unregister_files rejects invalid ring",
        );
        sub.assert_eq(
            net::tcp_send_fastopen_to(-1, "127.0.0.1", 80, "hi"),
            -1,
            "tcp_send_fastopen_to rejects invalid fd",
        );
    };

    t.run("Live UDP ECN/PKTINFO and Epoll readiness") { sub =>
        let srv = net::udp_bind("127.0.0.1", 0);
        sub.assert_true(srv > 0, "UDP bind succeeds");
        defer net::tcp_close(srv);
        let port = net::tcp_getsockname_port(srv);
        sub.assert_true(port > 0, "UDP ephemeral port assigned");

        let _ = net::udp_set_ecn(srv, true);
        let _ = net::udp_set_pktinfo(srv, true);
        let _ = net::udp_set_gso(srv, 1200);
        let _ = net::udp_set_gro(srv, true);

        let cli = net::udp_bind("127.0.0.1", 0);
        sub.assert_true(cli > 0, "Client UDP bind succeeds");
        defer net::tcp_close(cli);

        let sent = net::udp_sendto_dual(cli, "hello-udp", "127.0.0.1", port);
        sub.assert_eq(sent, 9, "UDP sendto delivers 9 bytes");

        let epfd = net::epoll_create();
        sub.assert_true(epfd > 0, "epoll_create succeeds");
        defer net::epoll_close(epfd);
        sub.assert_true(net::epoll_add(epfd, srv, net::EPOLL_READ, 999), "epoll_add succeeds");

        var out_fds: i64[8] = [0; 8];
        var out_ud:  u64[8] = [0; 8];
        var out_ev:  u32[8] = [0; 8];
        let nw = net_internal::epoll_wait_events_direct(epfd, out_fds[..], out_ud[..], out_ev[..], 200);
        sub.assert_true(nw >= 1, "epoll_wait_events_direct observes UDP readability");
        sub.assert_eq(out_ud[0], 999, "epoll udata preserved");

        var buf:     u8[64] = [0; 64];
        var pip:     u8[64] = [0; 64];
        var lip:     u8[64] = [0; 64];
        var pip_len: i32    = 0;
        var lip_len: i32    = 0;
        var pport:   u16    = 0;
        var ecn:     i32    = 0;
        let recvd = net::udp_recvfrom_meta(srv, buf[..], pip[..], pip_len, pport, ecn, lip[..], lip_len);
        sub.assert_eq(recvd, 9, "udp_recvfrom_meta reads 9 bytes");
        sub.assert_true(pip_len > 0, "udp_recvfrom_meta reports peer ip");
        sub.assert_bytes_eq(buf[..9], "hello-udp", "UDP meta payload matches");
    };
}

fn test_task3_host_pool_he_proxy_dst(t: lit::T&) {
    t.run("HostLoop probe config, accel 256 slots, and accepted peer_addr") { sub =>
        sub.assert_false(
            io::DEFAULT_HOST_LOOP_DRIVER_CFG.is_probed,
            "HostLoop driver cfg probes real OS driver",
        );
        sub.assert_eq(net_internal::NET_HOST_ACCEL_SLOTS, 256, "Accel slots raised to 256");

        var lp = io::HostLoop { .. };
        defer io::close_host_loop(lp);
        let lst, err_l = io::listen(lp, "127.0.0.1:0", 1);
        sub.assert_true(err_l.kind == io::ListenErrorKind.None, "HostLoop listens");
        let port = io::listener_port(lp, lst);
        sub.assert_true(port > 0, "Listener bound ephemeral port");

        var target: u8[..64] = [];
        let _ = target.try_append("127.0.0.1:");
        var pbuf: u8[..16] = [];
        port.format_u32_dec(pbuf);
        let _ = target.try_append(pbuf[..]);

        let c_link = io::dial(lp, target[..], 2, 1000);
        sub.assert_true(io::is_valid(c_link), "HostLoop dial issued");

        var accepted_peer = io::Address { .. };
        var batch = io::PollBatch { .. };
        for _ in 20 {
            var cur = io::PassCursor { .. };
            io::begin_pass(lp, batch, cur);
            loop {
                let ev, more = io::next_pass_event(lp, batch, cur);
                match ev {
                    Opened o => {
                        if o.listener.id == lst.id {
                            accepted_peer = io::peer_address(lp, o.link);
                        }
                    },
                    _ => {},
                };
                guard more else { break; }
            }
            if !io::is_empty(accepted_peer) { break; }
            sleep_ms(5);
        }
        sub.assert_false(io::is_empty(accepted_peer), "Accepted HostLoop link has peer_addr");

        var cork_sent: i64 = 0;
        sub.assert_eq(
            net::reactor_drain_cork_wire_nb(-1, "wire", cork_sent),
            -1,
            "Non-blocking cork drain returns -1 on bad fd",
        );
    };

    t.run("StreamPool soft cap, POLL_ERROR bitmask, and TCP_PEEK liveness") { sub =>
        sub.assert_eq(net::DEFAULT_SOCKET_SOFT_CAP_PER_POOL, 64, "StreamPool soft cap aligned at 64");
        sub.assert_true(
            net_internal::is_epoll_rdhup_signaled(core::POLL_ERROR),
            "POLL_ERROR recognized as disconnect signal",
        );

        let srv = net::tcp_listen("127.0.0.1", 0, 4);
        sub.assert_true(srv > 0, "TCP listener open");
        defer net::tcp_close(srv);
        let port = net::tcp_getsockname_port(srv);
        let cfd = net::tcp_connect("127.0.0.1", port, 1000);
        sub.assert_true(cfd > 0, "TCP client connected");
        let afd = net::tcp_accept(srv, 1000);
        sub.assert_true(afd > 0, "TCP server accepted");

        var pconn = net::PooledConnection {
            transport:  net::Transport.Tcp { fd: cfd },
            cert_valid: true,
            ..
        };
        sub.assert_true(net::is_connection_healthy(pconn, 2000000000, true), "Open idle TCP socket healthy");
        net::tcp_close(afd);
        sleep_ms(20);
        sub.assert_false(
            net::is_connection_healthy(pconn, 2000000000, true),
            "Closed peer TCP socket detected via MSG_PEEK",
        );
    };

    t.run("Happy Eyeballs live dial and no 192.0.2.1 NAT64 fallback") { sub =>
        var empty_mgr = net::new_attempt_manager(250);
        net_internal::synthesize_nat64_candidate(empty_mgr);
        sub.assert_eq(empty_mgr.pending_candidates.len, 0, "No hardcoded 192.0.2.1 NAT64 fallback");

        let srv = net::tcp_listen("127.0.0.1", 0, 4);
        sub.assert_true(srv > 0, "HE listener open");
        defer net::tcp_close(srv);
        let port = net::tcp_getsockname_port(srv);
        var win_ip: u8[..64] = [];
        let fd = net::tcp_connect_happy_eyeballs("127.0.0.1", port, win_ip, 1000, 20);
        sub.assert_true(fd > 0, "Happy Eyeballs connects live loopback");
        sub.assert_bytes_eq(win_ip[..], "127.0.0.1", "Happy Eyeballs records connected IP");
        net::tcp_close(fd);
    };

    t.run("NO_PROXY, PROXYv2 IPv4-mapped IPv6, UDP peer filter, and Slowloris Expect: 100-continue") { sub =>
        sub.assert_true(net::should_bypass_proxy("api.example.com", 443, ".example.com"), "Suffix match");
        sub.assert_true(net::should_bypass_proxy("10.1.2.3", 80, "10.0.0.0/8"), "CIDR match");
        sub.assert_false(net::should_bypass_proxy("api.example.com", 443, "example.com:8080"), "Port mismatch");

        var pp_hdr = net::ProxyHeader {
            version:   net::ProxyProtocolVersion.V2,
            command:   net::ProxyCommand.Proxy,
            family:    net::ProxyAddressFamily.Inet6,
            transport: net::ProxyTransportProtocol.Stream,
            src_ipv4:  [192, 0, 2, 10],
            dst_ipv4:  [198, 51, 100, 20],
            src_port:  12345,
            dst_port:  443,
            ..
        };
        var pp_wire: u8[..128] = [];
        sub.assert_true(net::format_proxy_v2(pp_hdr, pp_wire), "PROXYv2 mapped v6 encodes");
        let parsed, _, ok_pp = net::parse_proxy_v2(pp_wire[..]);
        sub.assert_true(ok_pp, "PROXYv2 mapped v6 decodes");
        sub.assert_eq(parsed.src_ipv4[0] as i32, 192, "Mapped v4 octet 0 extracted");
        sub.assert_eq(parsed.src_ipv4[3] as i32, 10, "Mapped v4 octet 3 extracted");

        let rx_fd = net::udp_bind("127.0.0.1", 0);
        let rx_port = net::tcp_getsockname_port(rx_fd);
        let good_tx = net::udp_bind("127.0.0.1", 0);
        let good_port = net::tcp_getsockname_port(good_tx);
        let bad_tx = net::udp_bind("127.0.0.1", 0);
        defer {
            net::tcp_close(rx_fd);
            net::tcp_close(good_tx);
            net::tcp_close(bad_tx);
        };
        var lo_ip4:     u32 = 0;
        var probe_port: u16 = 0;
        let _ = net::udp_sendto_dual(good_tx, "probe", "127.0.0.1", rx_port);
        var pbuf: u8[8] = [0; 8];
        let p_rc = net::udp_recvfrom(rx_fd, pbuf[..], 200, lo_ip4, probe_port);
        sub.assert_eq(p_rc, 5, "Derived native network-order 127.0.0.1 from recvfrom");
        let _ = net::udp_sendto_dual(bad_tx, "spoof", "127.0.0.1", rx_port);
        let _ = net::udp_sendto_dual(good_tx, "valid", "127.0.0.1", rx_port);
        let t_udp: net::Transport = net::Transport.Udp { fd: rx_fd, peer_ip4: lo_ip4, peer_port: good_port };
        var ubuf: u8[16] = [0; 16];
        let ulen = t_udp.recv_slice(ubuf[..], 200);
        sub.assert_eq(ulen, 5, "Transport.Udp filtered spoofed datagram and received valid peer");
        sub.assert_bytes_eq(ubuf[..5], "valid", "Valid UDP peer datagram payload matches");

        var sr = net::new_header_reader(net::SlowlorisDefenseConfig { expect_continue_timeout_ns: 100, .. }, 0);
        net::mark_expect_continue_sent(sr, 1000);
        let viol = net::feed_header_bytes(sr, "", 1150);
        sub.assert_true(
            viol == net::SlowlorisViolation.ExpectContinueTimeoutExpired,
            "Expect: 100-continue deadline enforced",
        );
    };

    t.run("DST 6 faults implemented (short_sendfile, eintr, uring_eagain, ECN, tls_unclean_eof)") { sub =>
        var w = net::DstWorld { .. };
        net::dst_init(w, 777, 1000000);
        defer net::dst_shutdown(w);
        let ep_a, _ = net::dst_add_endpoint(w, 0x0A000001, 10000);
        let ep_b, _ = net::dst_add_endpoint(w, 0x0A000002, 443);

        let tcp_cfg = net::DstFaultConfig {
            short_sendfile:  true,
            eintr_every_n:   2,
            uring_eagain:    true,
            tls_unclean_eof: true,
            ..
        };
        let tlink, ok_tl = net::dst_open_tcp_link(w, ep_a, ep_b, tcp_cfg);
        sub.assert_true(ok_tl, "DST TCP link open");

        let s1, e1 = net::dst_tcp_send(w, tlink, net::DstDir.AToB, "abcdefgh");
        sub.assert_true(e1 == core::IoError.WouldBlock, "uring_eagain hits first op");
        sub.assert_eq(s1, 0, "0 bytes on WouldBlock");

        let s2, e2 = net::dst_tcp_send(w, tlink, net::DstDir.AToB, "abcdefgh");
        sub.assert_true(e2 == core::IoError.WouldBlock, "eintr_every_n hits second op");
        sub.assert_eq(s2, 0, "0 bytes on EINTR");

        let s3, e3 = net::dst_tcp_send(w, tlink, net::DstDir.AToB, "abcdefgh");
        sub.assert_true(s3 > 0 && s3 < 8, "short_sendfile truncates send budget");
        sub.assert_true(e3 == core::IoError.ShortWrite, "short_sendfile returns ShortWrite");

        sub.assert_true(net::dst_tcp_shutdown_write(w, tlink, net::DstDir.AToB), "FIN queued");
        let _ = net::dst_run_until(w, 100000000);
        var rbuf: u8[32] = [0; 32];
        var got_unclean_eof = false;
        for _ in 16 {
            let rn, re = net::dst_tcp_recv(w, tlink, net::DstDir.AToB, rbuf[..]);
            if re == core::IoError.UnexpectedEof {
                sub.assert_eq(rn, 0, "tls_unclean_eof yields 0 bytes");
                got_unclean_eof = true;
                break;
            }
        }
        sub.assert_true(got_unclean_eof, "tls_unclean_eof yields UnexpectedEof");

        let u_bleach = net::DstFaultConfig { ecn_bleach: true, .. };
        let u_ce = net::DstFaultConfig { ecn_ce_all: true, .. };
        let ul_b, _ = net::dst_open_udp_link(w, ep_a, ep_b, u_bleach);
        let ul_c, _ = net::dst_open_udp_link(w, ep_a, ep_b, u_ce);
        sub.assert_true(net::dst_udp_send_ecn(w, ul_b, net::DstDir.AToB, "pkt1", 2), "UDP bleach sent");
        sub.assert_true(net::dst_udp_send_ecn(w, ul_c, net::DstDir.AToB, "pkt2", 2), "UDP CE sent");
        let _ = net::dst_run_until(w, 200000000);

        var ecn_out: u8 = 99;
        let n_b, _, _, ok_rb = net::dst_udp_recv_ecn(w, ul_b, net::DstDir.AToB, rbuf[..], ecn_out);
        sub.assert_true(ok_rb && n_b == 4, "UDP bleach received");
        sub.assert_eq(ecn_out as i32, 0, "ECN bleached to 0");

        let n_c, _, _, ok_rc = net::dst_udp_recv_ecn(w, ul_c, net::DstDir.AToB, rbuf[..], ecn_out);
        sub.assert_true(ok_rc && n_c == 4, "UDP CE received");
        sub.assert_eq(ecn_out as i32, 3, "ECN set to CE (3)");
    };
}

fn main() {
    var runner = lit::new_runner("regress_net_shims_uncut_test");
    lit::run_case(runner, "Task 1: Probes and L2 codecs", test_task1_probes_and_l2);
    lit::run_case(runner, "Task 2: io_uring, Epoll, UDP meta", test_task2_uring_spsc_epoll_udp);
    lit::run_case(runner, "Task 3: HostLoop, Pool, HE, Proxy, DST", test_task3_host_pool_he_proxy_dst);
    let ok = lit::finish(runner);
    assert(ok);
}

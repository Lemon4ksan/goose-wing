// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RUN: goose build -O2 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace client = wing_client;
namespace core = wing_core;
namespace http = wing_http;
namespace http3 = wing_http3;
namespace net = wing_net;
namespace net_internal = wing_net_internal;
namespace rfc = wing_rfc;
namespace server = wing_server;
namespace server_internal = wing_server_internal;
namespace tls = wing_tls;
namespace tls_internal = wing_tls_internal;

fn test_driver_slice_abis() {
    var empty_res: net_internal::RioResult[..64] = [];
    assert(net_internal::rio_drain_completions(0, empty_res) == 0);

    var sqe = net_internal::UringSqe { .. };
    net_internal::uring_prep_poll_add(sqe, 5, 1, 0xABCD);
    assert(sqe.opcode == net_internal::URING_OP_POLL_ADD && sqe.fd == 5 && sqe.op_flags == 1 && sqe.user_data == 0xABCD);
    net_internal::uring_prep_poll_remove(sqe, 0xABCD, 0xABCE);
    assert(sqe.opcode == net_internal::URING_OP_POLL_REMOVE && sqe.addr == 0xABCD && sqe.user_data == 0xABCE);
    net_internal::uring_prep_sqe_recv_multishot(sqe, 7, 3, 0x9999);
    assert(sqe.opcode == net_internal::URING_OP_RECV && sqe.buf_index == 3 && sqe.ioprio == net_internal::URING_RECV_MULTISHOT);
    net_internal::uring_prep_recvmsg(sqe, 8, 0x1000, 2, 0x8888);
    assert(sqe.opcode == net_internal::URING_OP_RECVMSG && sqe.fd == 8 && sqe.op_flags == 2);

    var sqe_batch: net_internal::UringSqe[1] = [sqe];
    var cqe_batch: net_internal::UringCqe[4] = [net_internal::UringCqe { .. }; 4];
    assert(net_internal::uring_submit_sqes(-1, sqe_batch[..]) < 0);
    assert(net_internal::uring_wait_cqes(-1, cqe_batch[..], 1, 0) < 0);
    let bad_pb, ok_pb = net_internal::uring_alloc_pbuf_ring(-1, 1, 16, 4096);
    assert(!ok_pb && bad_pb == 0);
    var dummy_dst: u8[16] = [0; 16];
    assert(net_internal::uring_read_pbuf(0, 0, 8, dummy_dst[..]) < 0);
    net_internal::uring_recycle_pbuf(0, 0);
    net_internal::uring_free_pbuf_ring(0);

    var kev_in:  net_internal::Kevent[1] = [net_internal::Kevent { .. }];
    var kev_out: net_internal::Kevent[4] = [net_internal::Kevent { .. }; 4];
    let kq_rc = net_internal::kqueue_poll_slice(-1, kev_in[..], kev_out[..], 0);
    assert(kq_rc < 0);

    if net_internal::detect_target_platform() == net_internal::TargetPlatform.Windows &&
        net_internal::native_rio_available() == 1 {
        let lfd = net_internal::rio_listen("127.0.0.1", 0, 16);
        assert(lfd > 0);
        let port = net::tcp_getsockname_port(lfd);
        assert(port > 0);
        let cfd = net::tcp_connect("127.0.0.1", port);
        assert(cfd > 0);
        let sfd = net_internal::rio_accept(lfd);
        assert(sfd > 0);
        let cq = net_internal::native_rio_create_cq(64);
        assert(cq != 0);
        let rq = net_internal::native_rio_create_rq_ctx(sfd, 16, 16, cq, cq, 777);
        assert(rq != 0);
        var backing: u8[4096] = [0; 4096];
        let buf_id = net_internal::native_rio_register_slice(backing[..]);
        assert(buf_id != 0);
        assert(net_internal::native_rio_post_recv(rq, buf_id, 0, 1024, 888) == 0);
        assert(net::tcp_send(cfd, "PING") == 4);
        assert(net_internal::rio_wait_cq(cq, 1000) >= 0);
        let drained = net_internal::rio_drain_completions(cq, empty_res);
        assert(drained == 1 && empty_res[0].bytes_transferred == 4);
        assert(empty_res[0].socket_context == 777 && empty_res[0].request_context == 888);
        assert(backing[..4] == "PING");

        backing[2048] = 'P';
        backing[2049] = 'O';
        backing[2050] = 'N';
        backing[2051] = 'G';
        assert(net_internal::native_rio_post_send(rq, buf_id, 2048, 4, 889) == 0);
        assert(net_internal::rio_wait_cq(cq, 1000) >= 0);
        let drained_tx = net_internal::rio_drain_completions(cq, empty_res);
        assert(drained_tx == 1 && empty_res[0].request_context == 889);
        var pong_rx: u8[8] = [0; 8];
        assert(net::tcp_recv_slice(cfd, pong_rx[..]) == 4 && pong_rx[..4] == "PONG");

        net_internal::native_rio_deregister_buffer(buf_id);
        net_internal::native_rio_close_cq(cq);
        net::tcp_close(sfd);
        net::tcp_close(cfd);
        net::tcp_close(lfd);
    }
    print("TASK1_DRIVER_ABIS: OK");
}

fn test_tls_slice_codecs_and_ktls_probe() {
    assert(net_internal::smartnic_model_name(net_internal::SmartNicModel.LinuxKtls).len > 0);
    let _ = net_internal::smartnic_probe_ktls();
    var dummy_rx: u8[16] = [0; 16];
    let bad_rx, bad_rt = net_internal::smartnic_recv_record(-1, dummy_rx[..]);
    assert(bad_rx < 0 && bad_rt == 0);
    assert(net_internal::smartnic_send_record(-1, "PING", rfc::TLS_CONTENT_APPLICATION_DATA) < 0);

    let slot_s = tls::alloc_cipher_slot();
    let slot_c = tls::alloc_cipher_slot();
    assert(slot_s != 0xFFFF && slot_c != 0xFFFF);
    let key: u8[16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
    let iv:  u8[12] = [9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 1, 2];
    tls_internal::init_cipher_slot_for_test(
        slot_s, rfc::TLS_CIPHER_AES_128_GCM_SHA256, key[..], iv, key[..], iv,
    );
    tls_internal::init_cipher_slot_for_test(
        slot_c, rfc::TLS_CIPHER_AES_128_GCM_SHA256, key[..], iv, key[..], iv,
    );

    // 1. App data roundtrip in memory
    var wire_buf: u8[..2048] = [];
    assert(tls::cipher_slot_seal_app_data(slot_c, "GET / HTTP/1.1\r\n\r\n", wire_buf));
    var plain_out: u8[..2048] = [];
    let cons1, st1 = tls::cipher_slot_unseal_records(slot_s, wire_buf[..10], plain_out);
    assert(cons1 == 0 && st1 == tls::SliceUnsealStatus.NeedMore && plain_out.len == 0);
    let cons2, st2 = tls::cipher_slot_unseal_records(slot_s, wire_buf[..], plain_out);
    assert(cons2 == wire_buf.len && st2 == tls::SliceUnsealStatus.Ok);
    assert(plain_out[..] == "GET / HTTP/1.1\r\n\r\n");

    // 2. Review Focus #4: Post-handshake NewSessionTicket (0x04 inside 0x16) cached & skipped, close_notify (0x15) closes
    var nst_msg: u8[20] = [
        4, 0, 0, 16,
        0, 0, 1, 0,
        1, 2, 3, 4,
        1, 0xAA,
        0, 2, 't', 'k',
        0, 0,
    ];
    var nst_rec: u8[64] = [0; 64];
    let nst_len, _, ok_nst = tls::record_seal_into(
        rfc::TLS_CIPHER_AES_128_GCM_SHA256, key[..], iv, 1, rfc::TLS_CONTENT_HANDSHAKE, nst_msg[..], nst_rec[..],
    );
    assert(ok_nst);
    plain_out.clear();
    let cons_nst, st_nst = tls::cipher_slot_unseal_records(slot_s, nst_rec[..nst_len], plain_out);
    assert(cons_nst == nst_len && st_nst == tls::SliceUnsealStatus.ControlHandled && plain_out.len == 0);

    var alert_msg: u8[2]  = [1, 0];
    var alert_rec: u8[64] = [0; 64];
    let al_len, _, ok_al = tls::record_seal_into(
        rfc::TLS_CIPHER_AES_128_GCM_SHA256, key[..], iv, 2, rfc::TLS_CONTENT_ALERT, alert_msg[..], alert_rec[..],
    );
    assert(ok_al);
    let cons_al, st_al = tls::cipher_slot_unseal_records(slot_s, alert_rec[..al_len], plain_out);
    assert(cons_al == al_len && st_al == tls::SliceUnsealStatus.Closed);

    let _, ktls_bad = tls::try_enable_ktls(slot_s, -1);
    assert(!ktls_bad);

    tls::free_cipher_slot(slot_s);
    tls::free_cipher_slot(slot_c);
    print("TASK2_TLS_SLICE_AND_KTLS: OK");
}

fn test_poller_live_socket_and_synthetic_fds() {
    let cfg = net_internal::auto_transport_driver_config();
    var p = net::new_poller(cfg);

    // Review Focus #2: synthetic FD 77 coexists with live sockets without POLLNVAL/EBADF failure
    assert(net::register_socket(p, 77, 7700, core::PollInterest.Read, core::PollTrigger.Edge));
    assert(net::simulate_read_ready(p, 77, 128));
    var evs: core::PollReadyEvent[..64] = [];
    let n_sim = net::poll_events(p, 0, 1000, evs);
    assert(n_sim == 1 && evs[0].tag == 7700 && (evs[0].events & core::POLL_READ) != 0);

    // Real loopback TCP readiness through Poller without manual enable_os_multiplexing
    let lfd = net::tcp_listen("127.0.0.1", 0);
    assert(lfd > 0);
    let port = net::tcp_getsockname_port(lfd);
    let cfd = net::tcp_connect("127.0.0.1", port);
    let sfd = net::tcp_accept(lfd);
    assert(cfd > 0 && sfd > 0);
    let _ = net::tcp_set_nonblocking(sfd, true);

    assert(net::register_socket(p, sfd as i32, 9001, core::PollInterest.Read, core::PollTrigger.Level));
    assert(net::tcp_send(cfd, "HELLO_POLLER") == 12);
    evs.clear();
    let n_live = net::poll_events(p, 500, 2000, evs);
    assert(n_live == 1 && evs[0].tag == 9001 && (evs[0].events & core::POLL_READ) != 0);

    var rx: u8[32] = [0; 32];
    let nr = net::tcp_recv_slice(sfd, rx[..]);
    assert(nr == 12 && rx[..12] == "HELLO_POLLER");

    assert(net::deregister_socket(p, 77));
    assert(net::deregister_socket(p, sfd as i32));
    net::tcp_close(sfd);
    net::tcp_close(cfd);
    net::tcp_close(lfd);
    net::close_poller(p);
    print("TASK3_POLLER_LIVE: OK");
}

fn test_reactor_accelerated_and_fallback(srv: server::HttpServer&) {
    srv.accel_mode = net::ReactorAccelMode.Auto;
    server::add_static_get_route(srv, "/", "text/plain", "ACCEL_OK");

    // 1. Accelerated listener (RIO on Windows, io_uring on Linux, kqueue on macOS)
    let lfd1 = server::reactor_listen_accelerated(srv, 32);
    assert(lfd1 > 0);
    let port1 = net::tcp_getsockname_port(lfd1);
    assert(port1 > 0);
    let cfd1 = net::tcp_connect("127.0.0.1", port1);
    assert(cfd1 > 0);
    assert(net::tcp_send(cfd1, "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n") > 0);
    let served1 = server::serve_reactor(srv, lfd1, 1);
    assert(served1 >= 1);
    var resp: u8[512] = [0; 512];
    let nr1 = net::tcp_recv_slice(cfd1, resp[..]);
    assert(nr1 > 0 && goose_core::starts_with(resp[..nr1], "HTTP/1.1 200"));
    assert(goose_core::contains(resp[..nr1], "ACCEL_OK"));
    net::tcp_close(cfd1);
    net::tcp_close(lfd1);

    // 2. Review Focus #1: Plain non-RIO tcp_listen socket passed to serve_reactor under Auto mode
    let lfd2 = net::tcp_listen("127.0.0.1", 0);
    assert(lfd2 > 0);
    let port2 = net::tcp_getsockname_port(lfd2);
    assert(port2 > 0);
    let cfd2 = net::tcp_connect("127.0.0.1", port2);
    assert(cfd2 > 0);
    assert(net::tcp_send(cfd2, "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n") > 0);
    let served2 = server::serve_reactor(srv, lfd2, 1);
    assert(served2 >= 1);
    let nr2 = net::tcp_recv_slice(cfd2, resp[..]);
    assert(nr2 > 0 && goose_core::starts_with(resp[..nr2], "HTTP/1.1 200"));
    assert(goose_core::contains(resp[..nr2], "ACCEL_OK"));
    net::tcp_close(cfd2);
    net::tcp_close(lfd2);

    // 3. Explicit PollFallback mode
    srv.accel_mode = net::ReactorAccelMode.PollFallback;
    let lfd3 = server::reactor_listen_accelerated(srv, 16);
    assert(lfd3 > 0);
    let port3 = net::tcp_getsockname_port(lfd3);
    let cfd3 = net::tcp_connect("127.0.0.1", port3);
    assert(cfd3 > 0);
    assert(net::tcp_send(cfd3, "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n") > 0);
    assert(server::serve_reactor(srv, lfd3, 1) >= 1);
    let nr3 = net::tcp_recv_slice(cfd3, resp[..]);
    assert(nr3 > 0 && goose_core::contains(resp[..nr3], "ACCEL_OK"));
    net::tcp_close(cfd3);
    net::tcp_close(lfd3);

    // 4. TLS reactor entrypoint guard + slice SQE helper smoke check
    let tls_cfg = tls::ServerHandshakeConfig { .. };
    assert(server::serve_reactor_tls(srv, -1, tls_cfg, 1) == 0);
    var send_sqe = net_internal::UringSqe { .. };
    net_internal::uring_prep_send_slice(send_sqe, 9, resp[..8], 555);
    assert(send_sqe.opcode == net_internal::URING_OP_SEND && send_sqe.len == 8 && send_sqe.addr != 0);
    print("TASK4_REACTOR_ACCEL: OK");
}

fn test_l2_udp_codec_and_malformed_inputs() {
    let src4 = net_internal::L2UdpEndpoint {
        mac:     [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
        ip:      [10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        is_ipv6: false,
        port:    54321,
    };
    let dst4 = net_internal::L2UdpEndpoint {
        mac:     [0x02, 0x00, 0x00, 0x00, 0x00, 0x02],
        ip:      [10, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        is_ipv6: false,
        port:    443,
    };

    var frame4: u8[..2048] = [];
    assert(net_internal::encode_l2_udp_frame(src4, dst4, "QUIC_PING", 0x1234, frame4));
    let parsed4, ok4 = net_internal::decode_l2_udp_frame(frame4[..]);
    assert(ok4 && parsed4.src.port == 54321 && parsed4.dst.port == 443);
    assert(frame4[parsed4.payload_offset..parsed4.payload_offset + parsed4.payload_len] == "QUIC_PING");

    // IPv6 roundtrip
    var src6 = src4;
    src6.is_ipv6 = true;
    src6.ip[15] = 1;
    var dst6 = dst4;
    dst6.is_ipv6 = true;
    dst6.ip[15] = 2;
    var frame6: u8[..2048] = [];
    assert(net_internal::encode_l2_udp_frame(src6, dst6, "H3_V6", 0, frame6));
    let parsed6, ok6 = net_internal::decode_l2_udp_frame(frame6[..]);
    assert(ok6 && parsed6.src.is_ipv6 && parsed6.dst.is_ipv6);
    assert(frame6[parsed6.payload_offset..parsed6.payload_offset + parsed6.payload_len] == "H3_V6");

    // Review Focus #3: reject IPv4 MF fragment, corrupted IPv4/UDP checksum, and truncated UDP length
    var frag_frame: u8[..2048] = [];
    let _ = frag_frame.try_set(frame4[..]);
    frag_frame[20] = 0x20;
    let _, ok_frag = net_internal::decode_l2_udp_frame(frag_frame[..]);
    assert(!ok_frag);

    var bad_csum: u8[..2048] = [];
    let _ = bad_csum.try_set(frame4[..]);
    bad_csum[24] ^= 0xFF;
    let _, ok_csum = net_internal::decode_l2_udp_frame(bad_csum[..]);
    assert(!ok_csum);

    var bad_udp_csum: u8[..2048] = [];
    let _ = bad_udp_csum.try_set(frame6[..]);
    bad_udp_csum[frame6.len - 1] ^= 0x01;
    let _, ok_ucsum = net_internal::decode_l2_udp_frame(bad_udp_csum[..]);
    assert(!ok_ucsum);

    let _, ok_trunc = net_internal::decode_l2_udp_frame(frame4[..frame4.len - 3]);
    assert(!ok_trunc);

    // Transactional out_frame hygiene on mismatched address family
    assert(!net_internal::encode_l2_udp_frame(src4, dst6, "BAD", 0, frame4) && frame4.len == 0);
    print("TASK5_L2_CODEC: OK");
}

fn test_h3_batched_udp_and_l2_kernel_bypass(srv: server::HttpServer&) {
    // 1. Review Focus #5: AF_XDP UMEM out-of-bounds, oversize, and clean out_frame checks
    var xsk, ok_xsk = net_internal::af_xdp_open_loopback(16, 2048);
    assert(ok_xsk);
    var big_buf: u8[..2060] = [];
    big_buf.resize(2060, 0xAA);
    assert(!net_internal::af_xdp_umem_write(xsk, 0, big_buf[..]));
    assert(!net_internal::af_xdp_umem_write(xsk, 16 * 2048, "OOB"));
    var rd_buf: u8[..2048] = [];
    let _ = rd_buf.try_set("DIRTY");
    assert(!net_internal::af_xdp_umem_read(xsk, 16 * 2048, 64, rd_buf) && rd_buf.len == 0);

    // 2. Build a QUIC Version Negotiation probe (unknown version 0xBAD00001, >= 1200 bytes)
    var quic_probe: u8[..1200] = [];
    quic_probe.resize(1200, 0);
    quic_probe[0] = 0xC0;
    quic_probe[1] = 0xBA;
    quic_probe[2] = 0xD0;
    quic_probe[3] = 0x00;
    quic_probe[4] = 0x01;
    quic_probe[5] = 8;
    quic_probe[6] = 0x11;
    quic_probe[14] = 8;
    quic_probe[15] = 0x22;
    quic_probe[24] = 16;

    let cli_ep = net_internal::L2UdpEndpoint {
        mac:     [0x02, 0, 0, 0, 0, 0x11],
        ip:      [192, 168, 1, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        is_ipv6: false,
        port:    55000,
    };
    let srv_ep = net_internal::L2UdpEndpoint {
        mac:     [0x02, 0, 0, 0, 0, 0x22],
        ip:      [192, 168, 1, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        is_ipv6: false,
        port:    443,
    };
    var l2_pkt: u8[..2048] = [];
    assert(net_internal::encode_l2_udp_frame(cli_ep, srv_ep, quic_probe[..], 1, l2_pkt));

    // 3. Pump through AF_XDP loopback serve_h3_l2 and verify L2 UDP Version-Negotiation reply
    assert(net_internal::af_xdp_umem_write(xsk, 0, l2_pkt[..]));
    assert(net_internal::af_xdp_inject_loopback_rx(xsk, 0, l2_pkt.len as u32));
    var h3_ep = server::new_h3_server_endpoint();
    defer server::close_h3_server_endpoint(h3_ep);
    let cfg_xdp = server::H3L2Config {
        backend:  server::H3L2Backend.AfXdp,
        local_ep: srv_ep,
        ..
    };
    assert(server::serve_h3_l2(srv, h3_ep, cfg_xdp, xsk, 1) == 1);
    let _, ok_comp = net_internal::af_xdp_complete_pop(xsk);
    assert(ok_comp);

    // 4. Pump through DPDK loopback serve_h3_l2 and verify decoded L2 UDP response in TX->RX ring
    var dpdk_dev = net_internal::new_dpdk_device(0);
    let dpdk_cfg = net_internal::DpdkPortConfig {
        port_id:        0,
        rx_queues:      1,
        tx_queues:      1,
        allow_loopback: true,
        ..
    };
    assert(net_internal::dpdk_init_port(dpdk_dev, dpdk_cfg) == 0);
    assert(net_internal::dpdk_start_port(dpdk_dev) == 0);
    assert(net_internal::dpdk_tx_packet_push(0, 0, l2_pkt[..]));
    let cfg_dpdk = server::H3L2Config {
        backend:       server::H3L2Backend.Dpdk,
        local_ep:      srv_ep,
        dpdk_port_id:  0,
        dpdk_queue_id: 0,
        ..
    };
    assert(server::serve_h3_l2(srv, h3_ep, cfg_dpdk, xsk, 1) == 1);
    var dpdk_replies: u8[..2048][..32] = [];
    let n_rep = net_internal::dpdk_rx_burst_read(0, 0, dpdk_replies);
    assert(n_rep == 1);
    let rep_parsed, ok_rep = net_internal::decode_l2_udp_frame(dpdk_replies[0][..]);
    assert(ok_rep && rep_parsed.src.port == 443 && rep_parsed.dst.port == 55000);
    let vn_payload = dpdk_replies[0][rep_parsed.payload_offset..rep_parsed.payload_offset + rep_parsed.payload_len];
    assert(vn_payload.len >= 7 && vn_payload[1] == 0 && vn_payload[2] == 0 && vn_payload[3] == 0 && vn_payload[4] == 0);

    net_internal::dpdk_stop_port(dpdk_dev);
    net_internal::af_xdp_close(xsk);
    print("TASK6_H3_BATCH_AND_L2: OK");
}

fn io_accel_append_pem(label: const u8[:], der: const u8[:], out: u8[>..]&) {
    out.append("-----BEGIN ");
    out.append(label);
    out.append("-----\n");
    var b64: u8[>..] = [];
    core::base64_encode(der, b64);
    out.append(b64[..]);
    out.append("\n-----END ");
    out.append(label);
    out.append("-----\n");
}

struct AccelH3WorkerCfg {
    udp_fd: i64    = -1,
    seed:   u8[32] = [0; 32],
}

thread_fn accel_encrypted_h3_worker(cfg: AccelH3WorkerCfg) {
    var srv = server::new_http_server("127.0.0.1", 0);
    server::add_static_get_route(srv, "/", "text/plain", "ACCEL_OK");

    var cert_der: u8[..2048] = [];
    assert(tls::build_test_ed25519_cert_der(cfg.seed, "localhost", "localhost", "127.0.0.1", cert_der));
    var cert_pem: u8[>..] = [];
    io_accel_append_pem("CERTIFICATE", cert_der[..], cert_pem);
    var pkcs8_der: u8[..64] = [];
    assert(pkcs8_der.try_append("\x30\x2E\x02\x01\x00\x30\x05\x06\x03\x2B\x65\x70\x04\x22\x04\x20"));
    assert(pkcs8_der.try_append(cfg.seed[..]));
    var key_pem: u8[>..] = [];
    io_accel_append_pem("PRIVATE KEY", pkcs8_der[..], key_pem);

    assert(server::serve_h3_with_certs(srv, cfg.udp_fd, cert_pem[..], key_pem[..], 1) == 1);
}

struct AccelH3ClientCfg {
    port: u16    = 0,
    seed: u8[32] = [0; 32],
}

fn run_encrypted_h3_client_get(cfg: AccelH3ClientCfg) {
    var cert_der: u8[..2048] = [];
    assert(tls::build_test_ed25519_cert_der(cfg.seed, "localhost", "localhost", "127.0.0.1", cert_der));

    var sess = client::new_session(client::Config {
        timeout_ms:           4000,
        allow_loopback_ssrf:  true,
        tls_use_system_roots: false,
        enable_altsvc:        true,
        ..
    });
    assert(client::add_trust_anchor_cert_der(sess, cert_der[..]));

    var origin: u8[..64] = [];
    assert(origin.try_append("https://127.0.0.1:"));
    cfg.port.format_u64_dec(origin);
    var alt_hdr: u8[..64] = [];
    http::format_altsvc_header(alt_hdr, "h3", cfg.port, 3600, false);
    let now_sec = div_euclid(client::effective_clock_us(sess), 1000000);
    sess.altsvc.update(origin[..], alt_hdr[..], now_sec);

    var url: u8[..80] = [];
    assert(url.try_append(origin[..]));
    assert(url.try_append("/"));
    let resp, err = client::get(sess, url[..]);
    assert(http::ok(err) && resp.status_code == 200);
    assert(resp.protocol[..] == "HTTP/3" && resp.body[..] == "ACCEL_OK");
}

thread_fn accel_encrypted_h3_client(cfg: AccelH3ClientCfg) {
    run_encrypted_h3_client_get(cfg);
}

fn run_encrypted_h3_accel_round(seed: const u8[32]&, cert_der: const u8[:], use_l2: bool) {
    let udp_srv = net::udp_open_dual("127.0.0.1", 0, 0);
    assert(udp_srv > 0);
    let udp_port = net::tcp_getsockname_port(udp_srv);
    assert(udp_port > 0);

    if use_l2 {
        let tid = thread_spawn(accel_encrypted_h3_client, AccelH3ClientCfg {
            port: udp_port, seed: seed,
        });
        var srv = server::new_http_server("127.0.0.1", 0);
        server::add_static_get_route(srv, "/", "text/plain", "ACCEL_OK");
        var cert_pem: u8[>..] = [];
        io_accel_append_pem("CERTIFICATE", cert_der, cert_pem);
        var pkcs8_der: u8[..64] = [];
        assert(pkcs8_der.try_append("\x30\x2E\x02\x01\x00\x30\x05\x06\x03\x2B\x65\x70\x04\x22\x04\x20"));
        assert(pkcs8_der.try_append(seed[..]));
        var key_pem: u8[>..] = [];
        io_accel_append_pem("PRIVATE KEY", pkcs8_der[..], key_pem);

        var h3_ep = server::new_h3_server_endpoint();
        defer server::close_h3_server_endpoint(h3_ep);
        assert(server::set_h3_endpoint_credentials_pem(h3_ep, cert_pem[..], key_pem[..]));
        var dummy_xsk = net_internal::new_af_xdp_socket();
        let cfg_fb = server::H3L2Config {
            backend: server::H3L2Backend.UdpFallback,
            udp_fd:  udp_srv,
            ..
        };
        assert(server::serve_h3_l2(srv, h3_ep, cfg_fb, dummy_xsk, 1) == 1);
        thread_wait(tid);
    } else {
        let tid = thread_spawn(accel_encrypted_h3_worker, AccelH3WorkerCfg {
            udp_fd: udp_srv, seed: seed,
        });
        run_encrypted_h3_client_get(AccelH3ClientCfg { port: udp_port, seed: seed });
        thread_wait(tid);
    }
    net::tcp_close(udp_srv);
}

fn test_cross_platform_live_batch_and_accelerators(srv: server::HttpServer&) {
    var seed: u8[32] = [0; 32];
    for i in 32 { seed[i] = (0x55 + i) as u8; }
    var cert_der: u8[..2048] = [];
    assert(tls::build_test_ed25519_cert_der(seed, "localhost", "localhost", "127.0.0.1", cert_der));

    // 1. Live encrypted HTTP/3 roundtrip over serve_h3_with_certs
    run_encrypted_h3_accel_round(seed, cert_der[..], false);

    // 2. Verify UdpFallback path of serve_h3_l2 over live encrypted QUIC/H3 UDP socket
    run_encrypted_h3_accel_round(seed, cert_der[..], true);

    // 3. Live Linux io_uring pbuf_ring + completion reactor roundtrip when running on Linux
    if net_internal::detect_target_platform() == net_internal::TargetPlatform.Linux {
        let rfd = net_internal::native_uring_create(64, 0);
        if rfd >= 0 {
            let pbuf_h, ok_pbuf = net_internal::uring_alloc_pbuf_ring(rfd, 1, 16, 4096);
            if ok_pbuf {
                net_internal::uring_recycle_pbuf(pbuf_h, 0);
                net_internal::uring_free_pbuf_ring(pbuf_h);
            }
            net_internal::native_uring_close(rfd);
        }
        srv.accel_mode = net::ReactorAccelMode.IoUring;
        let lfd = server::reactor_listen_accelerated(srv, 16);
        assert(lfd > 0);
        let lport = net::tcp_getsockname_port(lfd);
        let cfd = net::tcp_connect("127.0.0.1", lport);
        assert(cfd > 0);
        assert(net::tcp_send(cfd, "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n") > 0);
        assert(server::serve_reactor(srv, lfd, 1) >= 1);
        var resp: u8[1024] = [0; 1024];
        let nr = net::tcp_recv_slice(cfd, resp[..]);
        assert(nr > 0 && goose_core::contains(resp[..nr], "ACCEL_OK"));
        net::tcp_close(cfd);
        net::tcp_close(lfd);
    }

    print("TASK7_CROSS_PLATFORM_E2E: OK");
}

fn test_review_fixes_timeouts_rio_cancel_and_ktls_keyupdate(srv: server::HttpServer&) {
    // 1. Important #1: millisecond-to-nanosecond conversion for io_uring / kqueue waits
    assert(net_internal::timeout_ms_to_ns(-1) == -1);
    assert(net_internal::timeout_ms_to_ns(0) == 0);
    assert(net_internal::timeout_ms_to_ns(10) == 10000000);
    assert(net_internal::timeout_ms_to_ns(250) == 250000000);

    if net_internal::detect_target_platform() == net_internal::TargetPlatform.Linux {
        let idle_cfg = net_internal::auto_transport_driver_config();
        var p_idle = net::new_poller(idle_cfg);
        let _ = net::enable_os_multiplexing(p_idle);
        var evs: core::PollReadyEvent[..64] = [];
        let t0 = core::monotonic_now().nanos;
        let _ = net::poll_events(p_idle, 20, t0, evs);
        let elapsed = goose_core::sub_sat_u64(core::monotonic_now().nanos, t0);
        assert(elapsed >= 12000000);
        net::close_poller(p_idle);
    }

    // 2. Important #2: synchronous AcceptEx cancellation drain before handle close on Windows RIO
    if net_internal::detect_target_platform() == net_internal::TargetPlatform.Windows &&
        net_internal::native_rio_available() == 1 {
        srv.accel_mode = net::ReactorAccelMode.Rio;
        let r_lfd = server::reactor_listen_accelerated(srv, 16);
        assert(r_lfd > 0);
        assert(net_internal::native_rio_poll_accept(r_lfd, 0) == 0);
        assert(net_internal::native_rio_cancel_accept(r_lfd) == 1);
        assert(net_internal::native_rio_cancel_accept(r_lfd) == 0);
        net::tcp_close(r_lfd);
    }

    // 3. Important #3: kTLS post-handshake KeyUpdate disconnect + EAGAIN non-close + NewSessionTicket skip
    let add_eagain, any_eagain, cls_eagain = server_internal::classify_ktls_recv_turn(-2, 0, "", 0);
    assert(add_eagain == 0 && !any_eagain && !cls_eagain);

    let nst_rec: u8[8] = [rfc::TLS_HS_NEW_SESSION_TICKET, 0, 0, 4, 0, 0, 0, 1];
    let add_nst, any_nst, cls_nst = server_internal::classify_ktls_recv_turn(8, rfc::TLS_CONTENT_HANDSHAKE, nst_rec[..], 0);
    assert(add_nst == 0 && !any_nst && !cls_nst);

    let ku_rec: u8[5] = [rfc::TLS_HS_KEY_UPDATE, 0, 0, 1, 0];
    let add_ku, any_ku, cls_ku = server_internal::classify_ktls_recv_turn(5, rfc::TLS_CONTENT_HANDSHAKE, ku_rec[..], 0);
    assert(add_ku == 0 && !any_ku && cls_ku);

    let al_rec: u8[2] = [1, 0];
    let add_al, any_al, cls_al = server_internal::classify_ktls_recv_turn(2, rfc::TLS_CONTENT_ALERT, al_rec[..], 0);
    assert(add_al == 0 && !any_al && cls_al);

    let add_app, any_app, cls_app = server_internal::classify_ktls_recv_turn(4, rfc::TLS_CONTENT_APPLICATION_DATA, "PING", 0);
    assert(add_app == 4 && any_app && !cls_app);

    print("FINAL_REVIEW_FIXES: OK");
}

// CHECK: TASK1_DRIVER_ABIS: OK
// CHECK: TASK2_TLS_SLICE_AND_KTLS: OK
// CHECK: TASK3_POLLER_LIVE: OK
// CHECK: TASK4_REACTOR_ACCEL: OK
// CHECK: TASK5_L2_CODEC: OK
// CHECK: TASK6_H3_BATCH_AND_L2: OK
// CHECK: TASK7_CROSS_PLATFORM_E2E: OK
// CHECK: FINAL_REVIEW_FIXES: OK
fn main() {
    var srv = server::new_http_server("127.0.0.1", 0);
    test_driver_slice_abis();
    test_tls_slice_codecs_and_ktls_probe();
    test_poller_live_socket_and_synthetic_fds();
    test_reactor_accelerated_and_fallback(srv);
    test_l2_udp_codec_and_malformed_inputs();
    test_h3_batched_udp_and_l2_kernel_bypass(srv);
    test_cross_platform_live_batch_and_accelerators(srv);
    test_review_fixes_timeouts_rio_cancel_and_ktls_keyupdate(srv);
}

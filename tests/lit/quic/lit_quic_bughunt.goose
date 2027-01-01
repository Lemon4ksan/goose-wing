// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Regression suite for Priority 2 QUIC bug hunt:
// - Shared unvalidated-address 3x anti-amplification budget (RFC 9000 Section 8.1)
// - Server-role probe anti-amplification & exact pn_len overhead in QuicEndpoint
// - quic_endpoint_probe_path honoring migration_disabled
// - ep_calc_peer_stream_limit defaulting to 0 before peer transport params (RFC 9000 Section 4.6)
// - Per-endpoint event queue quotas and fair-share reclamation across QuicEndpoint/QuicServerEndpoint
// - Rule 11 zeroization, dead cipher 0x1304 rejection, key_update_count parity, replay ring wrap,
//   and non-zero now_ns enforcement when sealing Retry/NEW_TOKEN tokens.
//
// RUN: goose build -O2 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s
// CHECK: CHECK_QUIC_BUGHUNT_OK

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace core = wing_core;
namespace quic = wing_quic;
namespace quic_internal = wing_quic_internal;
namespace rfc = wing_rfc;
namespace tls = wing_tls;

const BH_ALPN: const u8[:] = "\x02h3";

fn seal_one_rtt_challenge_ping(
    cli_tx:     const quic::PnSpaceState&,
    dcid:       const u8[:],
    pn:         u64,
    challenge:  const u8[8]&,
    pad_to_min: bool,
    out_pkt:    u8[..1500]&,
) {
    var plain: u8[..1500] = [];
    assert(quic::encode_path_challenge_frame(challenge, plain));
    assert(quic::encode_ping_frame(plain));
    let hdr_est = (18 + dcid.len) as u64;
    if pad_to_min && goose_core::add_sat_u64(hdr_est, plain.len as u64) < rfc::QUIC_MIN_INITIAL_DATAGRAM_LEN {
        let need = goose_core::sub_sat_u64(
            rfc::QUIC_MIN_INITIAL_DATAGRAM_LEN,
            goose_core::add_sat_u64(hdr_est, plain.len as u64),
        );
        assert(quic::encode_padding_frame(plain, need));
    }
    var hdr = quic::QuicHeader {
        header_type:   quic::QuicHeaderType.OneRtt,
        packet_number: pn,
        ..
    };
    assert(hdr.dcid.try_set(dcid));
    out_pkt.clear();
    assert(quic::seal_packet(cli_tx, hdr, 1, plain[..], out_pkt));
}

fn seal_one_rtt_challenge_only(
    cli_tx:    const quic::PnSpaceState&,
    dcid:      const u8[:],
    pn:        u64,
    challenge: const u8[8]&,
    pad_plain: u64,
    out_pkt:   u8[..1500]&,
) {
    var plain: u8[..1500] = [];
    assert(quic::encode_path_challenge_frame(challenge, plain));
    if pad_plain > 0 {
        assert(quic::encode_padding_frame(plain, pad_plain));
    }
    var hdr = quic::QuicHeader {
        header_type:   quic::QuicHeaderType.OneRtt,
        packet_number: pn,
        ..
    };
    assert(hdr.dcid.try_set(dcid));
    out_pkt.clear();
    assert(quic::seal_packet(cli_tx, hdr, 1, plain[..], out_pkt));
}

fn setup_bh_key_pair(rx_space: quic::PnSpaceState&, tx_space: quic::PnSpaceState&, cli_tx: quic::PnSpaceState&) {
    let sec_rx: u8[32] = [0x41; 32];
    let sec_tx: u8[32] = [0x42; 32];
    assert(quic_internal::quic_derive_and_install_keys(
        rx_space, sec_rx[..], rfc::TLS_CIPHER_AES_128_GCM_SHA256, rfc::QUIC_VERSION_1, true,
    ));
    assert(quic_internal::quic_derive_and_install_keys(
        cli_tx, sec_rx[..], rfc::TLS_CIPHER_AES_128_GCM_SHA256, rfc::QUIC_VERSION_1, true,
    ));
    assert(quic_internal::quic_derive_and_install_keys(
        tx_space, sec_tx[..], rfc::TLS_CIPHER_AES_128_GCM_SHA256, rfc::QUIC_VERSION_1, true,
    ));
}

fn test_srv_shared_unvalidated_3x_budget() {
    var srv_ep = quic::quic_server_open(BH_ALPN, 8, 120000);
    assert(srv_ep.slot_idx >= 0);
    defer quic::quic_server_close(srv_ep);
    let eslot .= quic::g_quic_srv_endpoints[srv_ep.slot_idx].value;

    let c_h, ok_ch = core::nest_arena_acquire(
        quic::g_quic_srv_conns, quic::g_quic_srv_conns_fs, 0, quic::QuicSrvConnSlot { .. },
    );
    assert(ok_ch);
    let c_idx = c_h.slot_idx;
    quic::g_quic_srv_conns[c_idx].value = quic::QuicSrvConnSlot {
        active:              true,
        ep_idx:              srv_ep.slot_idx,
        ep_gen:              srv_ep.generation,
        conn_id:             77001,
        conn:                quic::new_server_connection("BHSRV001"),
        peer_port:           4444,
        handshake_confirmed: true,
        ..
    };
    eslot.active_conns += 1;
    quic::srv_index_conn_slot(c_idx);
    let cslot .= quic::g_quic_srv_conns[c_idx].value;
    assert(cslot.peer_ip.try_set("127.0.0.1"));
    assert(cslot.conn.dcid.try_set("BHCLI001"));
    cslot.conn.state = quic::QuicConnState.Established;
    cslot.conn.validated_address = true;

    var cli_tx = quic::PnSpaceState { .. };
    setup_bh_key_pair(cslot.conn.app_space, cslot.conn.tx_app_space, cli_tx);

    var chall:  u8[8]      = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    var pkt_in: u8[..1500] = [];
    seal_one_rtt_challenge_ping(cli_tx, "BHSRV001", 1, chall, true, pkt_in);
    assert(pkt_in.len == 1200);

    var now_ns: u64 = 1000000000;
    assert(quic::process_conn_datagram_packets(
        eslot, c_idx, pkt_in[..], "198.51.100.9", 5555, now_ns, false,
    ));

    var out_pkt: u8[..1500] = [];
    var ack_el = false;
    var total_tx: u64 = 0;
    assert(quic::try_emit_srv_unvalidated_path_resp_packet(cslot, 1280, now_ns / 1000, out_pkt, ack_el));
    total_tx += out_pkt.len as u64;
    // Simulate try_poll_conn_slot_transmit clearing path_resp_ip/port immediately after TX.
    cslot.path_resp_ip.clear();
    cslot.path_resp_port = 0;

    for _ in 5 {
        out_pkt.clear();
        if quic::try_emit_srv_probe_packet(cslot, 1280, now_ns / 1000, out_pkt, ack_el) {
            total_tx += out_pkt.len as u64;
        }
        now_ns += 5000000000;
        quic::quic_server_on_timeout(srv_ep, now_ns);
    }
    assert(total_tx <= 3600);
    assert(total_tx == 3600);
    assert(cslot.conn.migration.probing_path.bytes_sent == 3600);
    assert(cslot.conn.migration.probing_path.bytes_received == 1200);

    // A follow-up 100 B probing-only PATH_CHALLENGE credits probing_path and caps response to 300 B.
    var pkt2: u8[..1500] = [];
    seal_one_rtt_challenge_only(cli_tx, "BHSRV001", 2, chall, 65, pkt2);
    assert(pkt2.len == 100);
    assert(quic::process_conn_datagram_packets(
        eslot, c_idx, pkt2[..], "198.51.100.9", 5555, now_ns, false,
    ));
    out_pkt.clear();
    assert(quic::try_emit_srv_unvalidated_path_resp_packet(cslot, 1280, now_ns / 1000, out_pkt, ack_el));
    assert((out_pkt.len as u64) <= 300);
    assert(cslot.conn.migration.probing_path.bytes_sent <= 3900);
}

fn test_ep_shared_unvalidated_3x_and_server_probe_aa() {
    let ep_cfg = quic::QuicEndpointConfig { accept_incoming: true, idle_timeout_ms: 120000, .. };
    var ep, ok_ep = quic::quic_endpoint_open(ep_cfg);
    assert(ok_ep);
    defer quic::quic_endpoint_close(ep);
    let eslot .= quic::g_quic_ep_endpoints[ep.slot_idx].value;

    let c_idx = quic::alloc_ep_conn_slot();
    assert(c_idx >= 0);
    let cslot .= quic::g_quic_ep_conns[c_idx].value;
    cslot = quic::QuicEpConnSlot {
        active:          true,
        ep_idx:          ep.slot_idx,
        ep_gen:          ep.generation,
        conn_id:         77002,
        conn:            quic::new_server_connection("BHEP0001"),
        peer_port:       4444,
        idle_timeout_ms: 120000,
        hs_phase:        quic::QuicEpHandshakePhase.ConfirmedPendingEmit,
        ..
    };
    eslot.active_conns += 1;
    quic::ep_index_conn_slot(c_idx);
    assert(cslot.peer_ip.try_set("127.0.0.1"));
    assert(cslot.conn.dcid.try_set("BHEPCLI1"));
    cslot.conn.state = quic::QuicConnState.Established;
    cslot.conn.validated_address = true;

    var cli_tx = quic::PnSpaceState { .. };
    setup_bh_key_pair(cslot.conn.app_space, cslot.conn.tx_app_space, cli_tx);

    // Server-role probe with 0 bytes received must fail closed even when bytes_sent == 0.
    let zero_addr = quic::new_endpoint_addr("203.0.113.10", 6000);
    let tok0: u8[8] = [0xAA; 8];
    quic::start_probing(cslot.conn.migration, zero_addr, tok0);
    cslot.path_probe_state = quic::QuicEpPathProbeState.ChallengeProbing;
    var out_pkt: u8[..1500] = [];
    var ack_el = false;
    assert(!quic::try_emit_ep_probe_packet(cslot, 1280, 1000, out_pkt, ack_el));
    assert(cslot.path_probe_state != quic::QuicEpPathProbeState.ChallengeActive
        && cslot.path_probe_state != quic::QuicEpPathProbeState.ChallengeProbing);

    // Exact pn_len == 4 overhead: 17 + 4 + 8 + 9 = 38 bytes; p_rem == 37 must fail and clear flags.
    cslot.next_tx_pn_app = 0x10000000;
    cslot.conn.app_space.largest_acked_pn = 0;
    cslot.conn.app_space.has_acked_packets = true;
    cslot.conn.migration.probing_path.bytes_received = 13; // 3 * 13 = 39
    cslot.conn.migration.probing_path.bytes_sent = 2;      // p_rem = 37 < 38
    cslot.path_probe_state = quic::QuicEpPathProbeState.ChallengeProbing;
    out_pkt.clear();
    assert(!quic::try_emit_ep_probe_packet(cslot, 1280, 1000, out_pkt, ack_el));
    assert(cslot.path_probe_state != quic::QuicEpPathProbeState.ChallengeActive
        && cslot.path_probe_state != quic::QuicEpPathProbeState.ChallengeProbing);

    // Reset probing and verify shared 3x budget across PATH_RESPONSE + PATH_CHALLENGE retries.
    cslot.next_tx_pn_app = 1;
    cslot.conn.app_space.has_acked_packets = false;
    cslot.conn.migration.has_probing_path = false;
    var chall:  u8[8]      = [0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22];
    var pkt_in: u8[..1500] = [];
    seal_one_rtt_challenge_ping(cli_tx, "BHEP0001", 1, chall, true, pkt_in);
    var now_ns: u64 = 2000000000;
    assert(quic::process_ep_conn_datagram(
        eslot, c_idx, pkt_in[..], "198.51.100.12", 6666, now_ns, false,
    ));
    out_pkt.clear();
    var total_tx: u64 = 0;
    assert(quic::try_emit_ep_unvalidated_path_resp_packet(cslot, 1280, now_ns / 1000, out_pkt, ack_el));
    total_tx += out_pkt.len as u64;
    cslot.path_resp_ip.clear();
    cslot.path_resp_port = 0;

    for _ in 5 {
        out_pkt.clear();
        if quic::try_emit_ep_probe_packet(cslot, 1280, now_ns / 1000, out_pkt, ack_el) {
            total_tx += out_pkt.len as u64;
        }
        now_ns += 5000000000;
        quic::quic_endpoint_on_timeout(ep, now_ns);
    }
    assert(total_tx <= 3600);
    assert(cslot.conn.migration.probing_path.bytes_sent == total_tx);
}

fn test_probe_path_respects_migration_disabled() {
    let ep_cfg = quic::QuicEndpointConfig { accept_incoming: true, .. };
    var ep, ok_ep = quic::quic_endpoint_open(ep_cfg);
    assert(ok_ep);
    defer quic::quic_endpoint_close(ep);
    let eslot .= quic::g_quic_ep_endpoints[ep.slot_idx].value;

    let c_idx = quic::alloc_ep_conn_slot();
    assert(c_idx >= 0);
    let cslot .= quic::g_quic_ep_conns[c_idx].value;
    cslot = quic::QuicEpConnSlot {
        active:  true,
        ep_idx:  ep.slot_idx,
        ep_gen:  ep.generation,
        conn_id: 77003,
        conn:    quic::new_server_connection("BHMD0001"),
        ..
    };
    eslot.active_conns += 1;
    quic::ep_index_conn_slot(c_idx);
    cslot.conn.migration.migration_disabled = true;

    assert(!quic::quic_endpoint_probe_path(ep, 77003, "203.0.113.55", 9000));
    assert(cslot.path_probe_state != quic::QuicEpPathProbeState.ChallengeActive
        && cslot.path_probe_state != quic::QuicEpPathProbeState.ChallengeProbing);
    assert(!cslot.conn.migration.has_probing_path);
}

fn test_ep_calc_peer_stream_limit_zero_default() {
    var tbl = quic::new_stream_table(quic::QuicRole.Client);
    assert(quic_internal::ep_calc_peer_stream_limit(tbl, true) == 0);
    assert(quic_internal::ep_calc_peer_stream_limit(tbl, false) == 0);
    tbl.has_remote_max_streams_bidi = true;
    tbl.remote_max_streams_bidi = 3;
    assert(quic_internal::ep_calc_peer_stream_limit(tbl, true) == 3);
    assert(quic_internal::ep_calc_peer_stream_limit(tbl, false) == 0);
}

fn test_event_queue_fairness() {
    let ep_cfg = quic::QuicEndpointConfig { accept_incoming: true, .. };
    var ep_a, ok_a = quic::quic_endpoint_open(ep_cfg);
    var ep_b, ok_b = quic::quic_endpoint_open(ep_cfg);
    var ep_c, ok_c = quic::quic_endpoint_open(ep_cfg);
    var ep_d, ok_d = quic::quic_endpoint_open(ep_cfg);
    var ep_e, ok_e = quic::quic_endpoint_open(ep_cfg);
    assert(ok_a && ok_b && ok_c && ok_d && ok_e);
    defer quic::quic_endpoint_close(ep_a);
    defer quic::quic_endpoint_close(ep_b);
    defer quic::quic_endpoint_close(ep_c);
    defer quic::quic_endpoint_close(ep_d);
    defer quic::quic_endpoint_close(ep_e);

    for i in 1200 {
        let _ = quic::enqueue_ep_event(
            quic::g_quic_ep_endpoints[ep_a.slot_idx].value,
            quic::QuicEndpointEventKind.ConnectionClosed,
            (i + 1) as u64, 0, "", false, 0, false, tls::Alert.InternalError,
        );
    }
    assert(quic::g_quic_ep_endpoints[ep_a.slot_idx].value.pending_events == quic::QUIC_EP_MAX_EP_EVENTS);
    assert(quic::quic_endpoint_drop_stats(ep_a).ep_quota_events == 176);

    // Fill the remaining global pool across ep_c, ep_d, ep_e (4 * 1024 == 4096).
    for i in 1024 {
        assert(quic::enqueue_ep_event(
            quic::g_quic_ep_endpoints[ep_c.slot_idx].value,
            quic::QuicEndpointEventKind.ConnectionClosed,
            (i + 1) as u64, 0, "", false, 0, false, tls::Alert.InternalError,
        ));
        assert(quic::enqueue_ep_event(
            quic::g_quic_ep_endpoints[ep_d.slot_idx].value,
            quic::QuicEndpointEventKind.ConnectionClosed,
            (i + 1) as u64, 0, "", false, 0, false, tls::Alert.InternalError,
        ));
        assert(quic::enqueue_ep_event(
            quic::g_quic_ep_endpoints[ep_e.slot_idx].value,
            quic::QuicEndpointEventKind.ConnectionClosed,
            (i + 1) as u64, 0, "", false, 0, false, tls::Alert.InternalError,
        ));
    }
    // ConnectionClosed is non-reclaimable, so ep_b must fail closed instead of dropping a close event.
    assert(!quic::enqueue_ep_event(
        quic::g_quic_ep_endpoints[ep_b.slot_idx].value,
        quic::QuicEndpointEventKind.HandshakeComplete,
        999, 0, "ok.example", true, 0, false, tls::Alert.InternalError,
    ));
    var ev_b = quic::QuicEndpointEvent { .. };
    assert(quic::quic_endpoint_poll_event(ep_a, ev_b));
    assert(ev_b.kind == quic::QuicEndpointEventKind.ConnectionClosed);
    assert(quic::enqueue_ep_event(
        quic::g_quic_ep_endpoints[ep_b.slot_idx].value,
        quic::QuicEndpointEventKind.HandshakeComplete,
        999, 0, "ok.example", true, 0, false, tls::Alert.InternalError,
    ));
    assert(quic::quic_endpoint_poll_event(ep_b, ev_b));
    assert(ev_b.kind == quic::QuicEndpointEventKind.HandshakeComplete && ev_b.conn_id == 999);
    assert(quic::g_quic_ep_events.len <= quic::QUIC_EP_MAX_GLOBAL_EVENTS);

    var srv_a = quic::quic_server_open(BH_ALPN, 8, 30000);
    var srv_b = quic::quic_server_open(BH_ALPN, 8, 30000);
    assert(srv_a.slot_idx >= 0 && srv_b.slot_idx >= 0);
    defer quic::quic_server_close(srv_a);
    defer quic::quic_server_close(srv_b);

    for i in 4200 {
        let _ = quic::enqueue_srv_event(
            quic::g_quic_srv_endpoints[srv_a.slot_idx].value,
            quic::QuicServerEventKind.ConnectionClosed,
            (i + 1) as u64, 0, "", 0,
        );
    }
    assert(quic::g_quic_srv_events.len == quic::QUIC_SRV_MAX_GLOBAL_EVENTS);
    assert(quic::quic_server_drop_stats(srv_a).global_pool_full == 104);
    // Accepted ConnectionClosed events must not be evicted when srv_b tries to enqueue.
    assert(!quic::enqueue_srv_event(
        quic::g_quic_srv_endpoints[srv_b.slot_idx].value,
        quic::QuicServerEventKind.HandshakeComplete,
        888, 0, "srv.example", 0,
    ));
    var sev_b = quic::QuicServerEvent { .. };
    var closed_cnt: i64 = 0;
    while quic::quic_server_poll_event(srv_a, sev_b) {
        assert(sev_b.kind == quic::QuicServerEventKind.ConnectionClosed);
        closed_cnt += 1;
    }
    assert(closed_cnt == quic::QUIC_SRV_MAX_GLOBAL_EVENTS);
    assert(quic::enqueue_srv_event(
        quic::g_quic_srv_endpoints[srv_b.slot_idx].value,
        quic::QuicServerEventKind.HandshakeComplete,
        888, 0, "srv.example", 0,
    ));
    assert(quic::quic_server_poll_event(srv_b, sev_b));
    assert(sev_b.kind == quic::QuicServerEventKind.HandshakeComplete && sev_b.conn_id == 888);
    assert(quic::g_quic_srv_events.len == quic::QUIC_SRV_MAX_GLOBAL_EVENTS);
}

fn fill_ep_protected_events(eslot: quic::QuicEpEndpointSlot&, conn_base: u64, count: i64) {
    for i in count {
        assert(quic::enqueue_ep_event(
            eslot,
            quic::QuicEndpointEventKind.NeedCredentials,
            conn_base + (i as u64), 0, "prot.example", false, 0, false, tls::Alert.InternalError,
        ));
    }
}

fn assert_ep_head_protected_order(ep: quic::QuicEndpoint&) {
    var ev = quic::QuicEndpointEvent { .. };
    assert(quic::quic_endpoint_poll_event(ep, ev));
    assert(ev.kind == quic::QuicEndpointEventKind.NeedCredentials && ev.conn_id == 101);
    assert(quic::quic_endpoint_poll_event(ep, ev));
    assert(ev.kind == quic::QuicEndpointEventKind.HandshakeComplete && ev.conn_id == 102);
    assert(quic::quic_endpoint_poll_event(ep, ev));
    assert(ev.kind == quic::QuicEndpointEventKind.StreamReadable && ev.conn_id == 103);
    assert(quic::quic_endpoint_poll_event(ep, ev));
    assert(ev.kind == quic::QuicEndpointEventKind.StreamReset && ev.conn_id == 104);
}

fn test_ep_event_reclaim_and_latches() {
    let ep_cfg = quic::QuicEndpointConfig { accept_incoming: true, .. };
    var ep_a, ok_a = quic::quic_endpoint_open(ep_cfg);
    var ep_b, ok_b = quic::quic_endpoint_open(ep_cfg);
    var ep_c, ok_c = quic::quic_endpoint_open(ep_cfg);
    var ep_d, ok_d = quic::quic_endpoint_open(ep_cfg);
    var ep_e, ok_e = quic::quic_endpoint_open(ep_cfg);
    assert(ok_a && ok_b && ok_c && ok_d && ok_e);
    defer quic::quic_endpoint_close(ep_a);
    defer quic::quic_endpoint_close(ep_b);
    defer quic::quic_endpoint_close(ep_c);
    defer quic::quic_endpoint_close(ep_d);
    defer quic::quic_endpoint_close(ep_e);

    let es_a .= quic::g_quic_ep_endpoints[ep_a.slot_idx].value;
    let err_a = tls::Alert.InternalError;
    let c_dummy_idx = quic::alloc_ep_conn_slot();
    assert(c_dummy_idx >= 0);
    let c_dummy .= quic::g_quic_ep_conns[c_dummy_idx].value;
    c_dummy = quic::QuicEpConnSlot {
        active: true, ep_idx: ep_a.slot_idx, ep_gen: ep_a.generation, conn_id: 2000, ..
    };
    es_a.active_conns += 1;
    quic::ep_index_conn_slot(c_dummy_idx);
    assert(quic::enqueue_ep_event(es_a, quic::QuicEndpointEventKind.NeedCredentials, 101, 0, "a", false, 0, false, err_a));
    assert(quic::enqueue_ep_event(es_a, quic::QuicEndpointEventKind.HandshakeComplete, 102, 0, "a", false, 0, false, err_a));
    assert(quic::enqueue_ep_event(es_a, quic::QuicEndpointEventKind.StreamReadable, 103, 0, "", false, 0, false, err_a));
    assert(quic::enqueue_ep_event(es_a, quic::QuicEndpointEventKind.StreamReset, 104, 4, "", false, 7, false, err_a));
    for i in 1020 {
        quic::enqueue_ep_addr_event(
            es_a, c_dummy, quic::QuicEndpointEventKind.NatAddAddress, 2000, (i + 1) as u64, "192.0.2.1", 4433, false,
        );
    }
    fill_ep_protected_events(quic::g_quic_ep_endpoints[ep_c.slot_idx].value, 3000, 1024);
    fill_ep_protected_events(quic::g_quic_ep_endpoints[ep_d.slot_idx].value, 5000, 1024);
    fill_ep_protected_events(quic::g_quic_ep_endpoints[ep_e.slot_idx].value, 7000, 1024);

    assert(quic::enqueue_ep_event(
        quic::g_quic_ep_endpoints[ep_b.slot_idx].value, quic::QuicEndpointEventKind.HandshakeComplete,
        9001, 0, "b.example", true, 0, false, err_a,
    ));
    assert_ep_head_protected_order(ep_a);

    let es_c .= quic::g_quic_ep_endpoints[ep_c.slot_idx].value;
    assert(!quic::enqueue_ep_event(es_c, quic::QuicEndpointEventKind.NeedCredentials, 9999, 0, "d", false, 0, false, err_a));
    let c_idx = quic::alloc_ep_conn_slot();
    assert(c_idx >= 0);
    let cslot .= quic::g_quic_ep_conns[c_idx].value;
    cslot = quic::QuicEpConnSlot {
        active:           true, ep_idx: ep_c.slot_idx, ep_gen: ep_c.generation, conn_id: 77010,
        conn:             quic::new_server_connection("BHLATCH1"),
        creds_state:      quic::QuicEpCredsState.Needed,
        last_activity_ns: 1000000000, ..
    };
    es_c.active_conns += 1;
    quic::ep_index_conn_slot(c_idx);
    cslot.conn.flow_ctrl = quic::new_flow_control(65536, 65536);
    cslot.conn.stream_table.max_streams_bidi = 100;
    quic::quic_endpoint_on_timeout(ep_c, 2000000000);
    assert(cslot.creds_state != quic::QuicEpCredsState.Emitted);
    let _, ok_st = quic::get_or_open_stream(cslot.conn.stream_table, 0);
    assert(ok_st);
    let sf = quic::QuicFrame { frame_type: quic::QuicFrameType.Stream, stream_id: 0, offset: 0, payload: "hi", .. };
    assert(quic::handle_ep_stream_frame(es_c, cslot, c_idx, sf, 2000000000));
    let s_slot = quic_internal::ep_stream_find_or_alloc(quic::g_quic_ep_streams, c_idx, 77010, 0, false);
    assert(s_slot >= 0 && !quic::g_quic_ep_streams.slots[s_slot].rx.rx_readable_queued);

    // Poll 2 slots and run timeout WITHOUT another STREAM frame: both deferred events deliver.
    var ev_c = quic::QuicEndpointEvent { .. };
    assert(quic::quic_endpoint_poll_event(ep_c, ev_c));
    assert(quic::quic_endpoint_poll_event(ep_c, ev_c));
    quic::quic_endpoint_on_timeout(ep_c, 2000000000);
    assert(cslot.creds_state == quic::QuicEpCredsState.Emitted);
    assert(quic::g_quic_ep_streams.slots[s_slot].rx.rx_readable_queued);
    var saw_creds = false;
    var saw_read = false;
    while quic::quic_endpoint_poll_event(ep_c, ev_c) {
        if ev_c.conn_id == 77010 && ev_c.kind == quic::QuicEndpointEventKind.NeedCredentials { saw_creds = true; }
        if ev_c.conn_id == 77010 && ev_c.kind == quic::QuicEndpointEventKind.StreamReadable && ev_c.stream_id == 0 {
            saw_read = true;
        }
    }
    assert(saw_creds && saw_read);
}

fn test_srv_event_reclaim_and_latches() {
    var srv_a = quic::quic_server_open(BH_ALPN, 8, 30000);
    var srv_b = quic::quic_server_open(BH_ALPN, 8, 30000);
    assert(srv_a.slot_idx >= 0 && srv_b.slot_idx >= 0);
    defer quic::quic_server_close(srv_a);
    defer quic::quic_server_close(srv_b);
    let ss_a .= quic::g_quic_srv_endpoints[srv_a.slot_idx].value;
    for i in 4096 {
        assert(quic::enqueue_srv_event(
            ss_a, quic::QuicServerEventKind.NeedSniCredentials, (9200 + i) as u64, 0, "p.example", 0,
        ));
    }
    assert(!quic::enqueue_srv_event(
        quic::g_quic_srv_endpoints[srv_b.slot_idx].value,
        quic::QuicServerEventKind.HandshakeComplete, 9003, 0, "blocked.example", 0,
    ));
    let sc_h, ok_sch = core::nest_arena_acquire(
        quic::g_quic_srv_conns, quic::g_quic_srv_conns_fs, 0, quic::QuicSrvConnSlot { .. },
    );
    assert(ok_sch);
    let sc_idx = sc_h.slot_idx;
    quic::g_quic_srv_conns[sc_idx].value = quic::QuicSrvConnSlot {
        active: true, ep_idx: srv_a.slot_idx, ep_gen: srv_a.generation, conn_id: 77011,
        conn:   quic::new_server_connection("BHSLATCH"), need_sni_creds: true, last_activity_ns: 1000000000, ..
    };
    ss_a.active_conns += 1;
    quic::srv_index_conn_slot(sc_idx);
    let scslot .= quic::g_quic_srv_conns[sc_idx].value;
    scslot.conn.flow_ctrl = quic::new_flow_control(65536, 65536);
    scslot.conn.stream_table.max_streams_bidi = 100;
    let _, ok_st = quic::get_or_open_stream(scslot.conn.stream_table, 0);
    assert(ok_st);
    quic::ingest_stream_frame_bytes(ss_a, scslot, sc_idx, 0, 0, "hi", false, 2000000000);
    let s_slot = quic_internal::ep_stream_find_or_alloc(quic::g_quic_srv_streams, sc_idx, 77011, 0, false);
    assert(s_slot >= 0 && !quic::g_quic_srv_streams.slots[s_slot].rx.rx_readable_queued);
    quic::quic_server_on_timeout(srv_a, 2000000000);
    assert(!scslot.sni_event_emitted);
    assert(!quic::g_quic_srv_streams.slots[s_slot].rx.rx_readable_queued);

    // Poll 2 slots and run timeout WITHOUT another STREAM frame: both deferred events deliver.
    var sev = quic::QuicServerEvent { .. };
    assert(quic::quic_server_poll_event(srv_a, sev));
    assert(quic::quic_server_poll_event(srv_a, sev));
    quic::quic_server_on_timeout(srv_a, 2000000000);
    assert(scslot.sni_event_emitted);
    assert(quic::g_quic_srv_streams.slots[s_slot].rx.rx_readable_queued);
    var saw_sni = false;
    var saw_read = false;
    while quic::quic_server_poll_event(srv_a, sev) {
        if sev.conn_id == 77011 && sev.kind == quic::QuicServerEventKind.NeedSniCredentials { saw_sni = true; }
        if sev.conn_id == 77011 && sev.kind == quic::QuicServerEventKind.StreamReadable && sev.stream_id == 0 {
            saw_read = true;
        }
    }
    assert(saw_sni && saw_read);
}

fn test_crypto_zeroize_and_misc_fixes() {
    // 1. Dead cipher 0x1304 rejected by install_zero_rtt_keys.
    var srv = quic::new_server_connection("BHZ00001");
    let k16:  u8[16] = [0x12; 16];
    let iv12: u8[12] = [0x34; 12];
    assert(!quic::install_zero_rtt_keys(srv, k16[..], k16[..], iv12[..], 0x1304));
    assert(quic::install_zero_rtt_keys(srv, k16[..], k16[..], iv12[..], rfc::TLS_CIPHER_AES_128_GCM_SHA256));

    // 2. quic_aead_open_raw clears out_plain on AEAD failure.
    var bad_ct:    u8[32]      = [0xAA; 32];
    var out_plain: u8[..16384] = [];
    assert(out_plain.try_set("SECRET_LEFTOVER"));
    assert(!quic_internal::quic_aead_open_raw(
        rfc::TLS_CIPHER_AES_128_GCM_SHA256, k16[..], iv12[..], 1, "aad", bad_ct[..], out_plain,
    ));
    assert(out_plain.len == 0);

    // 3. Key Update uses key_update_count instead of 1-bit key_phase parity.
    var ku_conn = quic::new_server_connection("BHKU0001");
    ku_conn.state = quic::QuicConnState.Established;
    let sec_rx: u8[32] = [0x51; 32];
    let sec_tx: u8[32] = [0x52; 32];
    assert(quic_internal::quic_derive_and_install_keys(
        ku_conn.app_space, sec_rx[..], rfc::TLS_CIPHER_AES_128_GCM_SHA256, rfc::QUIC_VERSION_1, true,
    ));
    assert(quic_internal::quic_derive_and_install_keys(
        ku_conn.tx_app_space, sec_tx[..], rfc::TLS_CIPHER_AES_128_GCM_SHA256, rfc::QUIC_VERSION_1, true,
    ));
    assert(quic_internal::quic_ratchet_space_keys(ku_conn.tx_app_space, rfc::QUIC_VERSION_1));
    assert(quic_internal::quic_ratchet_space_keys(ku_conn.tx_app_space, rfc::QUIC_VERSION_1));
    assert(ku_conn.tx_app_space.key_update_count == 2 && !ku_conn.tx_app_space.key_phase);

    var next_s:  u8[..48] = [];
    var next_k:  u8[..32] = [];
    var next_iv: u8[..12] = [];
    assert(quic_internal::quic_derive_next_key_update(
        rfc::TLS_CIPHER_AES_128_GCM_SHA256, rfc::QUIC_VERSION_1, sec_rx[..], next_s, next_k, next_iv,
    ));
    var peer_next = quic::PnSpaceState {
        cipher_suite:   rfc::TLS_CIPHER_AES_128_GCM_SHA256,
        keys_installed: true,
        ..
    };
    assert(peer_next.aead_key.try_set(next_k[..]) && peer_next.aead_iv.try_set(next_iv[..]));
    var iv_arr: u8[12] = [0; 12];
    for i in 12 { iv_arr[i] = next_iv[i]; }
    let nonce, ok_n = quic::compute_multipath_nonce(iv_arr, 0, 5);
    assert(ok_n);
    var ct: u8[..64] = [];
    assert(ct.try_push(0x01)); // PING frame
    let aad: u8[2] = [0x44, 0x05];
    let tag, ok_s = quic_internal::quic_aead_seal_payload_inplace(peer_next, nonce, aad[..], ct[..]);
    assert(ok_s && ct.try_append(tag[..]));
    let hdr = quic::QuicHeader {
        header_type:   quic::QuicHeaderType.OneRtt,
        packet_number: 5,
        key_phase:     true,
        ..
    };
    var ku_plain: u8[..16384] = [];
    let err_ku, ok_ku = quic_internal::try_peer_key_update_open(
        ku_conn, hdr, 5, 0x44, aad[..], ct[..], ku_plain,
    );
    assert(ok_ku && err_ku == 0);
    assert(ku_conn.app_space.key_update_count == 1);
    assert(ku_conn.tx_app_space.key_update_count == 2);

    // 4. ep_replay_cache_check_and_insert wraps ring_pos cleanly from 0xFFFFFFFF.
    var hashes:   u64[..64] = [];
    var ring_pos: u32       = 0xFFFFFFFF;
    var tok_buf:  u8[8]     = [0; 8];
    for k in 70 {
        goose_core::write_be_u64_at(tok_buf[..], 0, (k + 1) as u64);
        assert(quic_internal::ep_replay_cache_check_and_insert(hashes, ring_pos, tok_buf[..]));
    }
    assert(hashes.len == 64);
    assert(ring_pos < 64);

    // 5. seal_ep_retry_token / seal_srv_address_token reject now_ns == 0.
    let ep_cfg = quic::QuicEndpointConfig { accept_incoming: true, enable_retry: true, .. };
    var ep, ok_ep = quic::quic_endpoint_open(ep_cfg);
    assert(ok_ep);
    defer quic::quic_endpoint_close(ep);
    var out_tok: u8[..128] = [];
    assert(!quic::seal_ep_retry_token(
        quic::g_quic_ep_endpoints[ep.slot_idx].value, "ODCID123", "192.0.2.1", 4444, 0, "RSCID123", out_tok,
    ));
    var srv_ep = quic::quic_server_open(BH_ALPN, 4, 30000, true);
    assert(srv_ep.slot_idx >= 0);
    defer quic::quic_server_close(srv_ep);
    assert(!quic::seal_srv_address_token(
        quic::g_quic_srv_endpoints[srv_ep.slot_idx].value,
        quic::QUIC_SRV_RETRY_TOKEN_VERSION, "ODCID123", "192.0.2.1", 4444, 0, "RSCID123", out_tok,
    ));

    // 6. handle_ep_mp_path_response zeroizes challenge_data upon valid match.
    let c_idx = quic::alloc_ep_conn_slot();
    assert(c_idx >= 0);
    let cslot .= quic::g_quic_ep_conns[c_idx].value;
    cslot = quic::QuicEpConnSlot {
        active:  true,
        ep_idx:  ep.slot_idx,
        ep_gen:  ep.generation,
        conn_id: 77004,
        conn:    quic::new_server_connection("BHMP0001"),
        ..
    };
    quic::g_quic_ep_endpoints[ep.slot_idx].value.active_conns += 1;
    quic::ep_index_conn_slot(c_idx);
    let p_idx = quic::mp_ensure_path_slot(cslot.conn.mp, 1);
    assert(p_idx >= 0);
    let mp_tok: u8[8] = [0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04];
    cslot.conn.mp.paths[p_idx].challenge_data = mp_tok;
    cslot.conn.mp.paths[p_idx].has_challenge = true;
    quic::handle_ep_mp_path_response(quic::g_quic_ep_endpoints[ep.slot_idx].value, cslot, 1, mp_tok[..]);
    assert(!cslot.conn.mp.paths[p_idx].has_challenge);
    for b in cslot.conn.mp.paths[p_idx].challenge_data {
        assert(b == 0);
    }
}

fn main() {
    test_srv_shared_unvalidated_3x_budget();
    test_ep_shared_unvalidated_3x_and_server_probe_aa();
    test_probe_path_respects_migration_disabled();
    test_ep_calc_peer_stream_limit_zero_default();
    test_event_queue_fairness();
    test_ep_event_reclaim_and_latches();
    test_srv_event_reclaim_and_latches();
    test_crypto_zeroize_and_misc_fixes();
    print("CHECK_QUIC_BUGHUNT_OK");
}

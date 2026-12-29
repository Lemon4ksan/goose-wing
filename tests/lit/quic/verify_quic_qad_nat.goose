// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Verification of IETF QUIC Address Discovery (OBSERVED_ADDRESS, TP 0x9f81a176)
// and n0 NAT Traversal (ADD_ADDRESS, REACH_OUT, REMOVE_ADDRESS, TP 0x3d7f91120401)
// wire codecs, transport parameters, and live bidirectional QuicEndpoint exchange.
// RUN: goose build -O2 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s
// CHECK: CHECK_QUIC_QAD_NAT_OK

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace core = wing_core;
namespace tls = wing_tls;
namespace quic = wing_quic;
namespace rfc = wing_rfc;

const ALPN_IROH_QAD: const u8[:] = "\x08iroh/p2p";

fn test_tp_qad_and_n0_nat_codecs() {
    var tp = quic::QuicTransportParams {
        original_destination_connection_id: [0x11, 0x22, 0x33, 0x44],
        initial_source_connection_id:       [0x55, 0x66, 0x77, 0x88],
        has_address_discovery:              true,
        address_discovery_mode:             2,
        nat_traversal_concurrency:          4,
        ..
    };
    var enc: u8[..256] = [];
    assert(quic::encode_transport_params(tp, true, enc));

    let dec, ok = quic::decode_transport_params(enc[..], true);
    assert(ok);
    assert(dec.has_address_discovery && dec.address_discovery_mode == 2);
    assert(dec.nat_traversal_concurrency == 4);

    // Reject illegal address_discovery mode (> 2) or 0 NAT traversal concurrency.
    var bad_tp = tp;
    bad_tp.address_discovery_mode = 3;
    var bad_enc: u8[..256] = [];
    assert(!quic::encode_transport_params(bad_tp, true, bad_enc));

    let min_tp = quic::QuicTransportParams {
        original_destination_connection_id: [0x11],
        initial_source_connection_id:       [0x22],
        ..
    };
    var raw_bad_qad: u8[..256] = [];
    assert(quic::encode_transport_params(min_tp, true, raw_bad_qad));
    let _ = rfc::encode_varint(rfc::QUIC_TP_ADDRESS_DISCOVERY, raw_bad_qad);
    let _ = raw_bad_qad.try_push(1);
    let _ = raw_bad_qad.try_push(3);
    let _, ok_bad_qad = quic::decode_transport_params(raw_bad_qad[..], true);
    assert(!ok_bad_qad);

    var raw_zero_nat: u8[..256] = [];
    assert(quic::encode_transport_params(min_tp, true, raw_zero_nat));
    let _ = rfc::encode_varint(rfc::QUIC_TP_N0_NAT_TRAVERSAL, raw_zero_nat);
    let _ = raw_zero_nat.try_push(1);
    let _ = raw_zero_nat.try_push(0);
    let _, ok_zero_nat = quic::decode_transport_params(raw_zero_nat[..], true);
    assert(!ok_zero_nat);
}

fn test_frame_wire_codecs() {
    var wire: u8[..256] = [];
    let ip4: u8[4]  = [198, 51, 100, 42];
    let ip6: u8[16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9];

    assert(quic::encode_observed_address_frame(7, ip4[..], 55443, wire));
    assert(quic::encode_add_address_frame(11, ip6[..], 4433, wire));
    assert(quic::encode_reach_out_frame(3, ip4[..], 9001, wire));
    assert(quic::encode_remove_address_frame(11, wire));

    var idx: i64 = 0;
    let f1, ok1 = quic::decode_frame_cursor(wire[..], idx);
    assert(ok1 && f1.frame_type == quic::QuicFrameType.ObservedAddress);
    assert(f1.stream_id == 7 && f1.max_data == 55443 && core::ct_eq_bytes(f1.payload, ip4[..]));

    let f2, ok2 = quic::decode_frame_cursor(wire[..], idx);
    assert(ok2 && f2.frame_type == quic::QuicFrameType.AddAddress);
    assert(f2.stream_id == 11 && f2.max_data == 4433 && core::ct_eq_bytes(f2.payload, ip6[..]));

    let f3, ok3 = quic::decode_frame_cursor(wire[..], idx);
    assert(ok3 && f3.frame_type == quic::QuicFrameType.ReachOut);
    assert(f3.stream_id == 3 && f3.max_data == 9001 && core::ct_eq_bytes(f3.payload, ip4[..]));

    let f4, ok4 = quic::decode_frame_cursor(wire[..], idx);
    assert(ok4 && f4.frame_type == quic::QuicFrameType.RemoveAddress && f4.stream_id == 11);
    assert(idx == wire.len);

    // Truncated frame must roll cursor back cleanly.
    var trunc_idx: i64 = 0;
    let _, ok_trunc = quic::decode_frame_cursor(wire[..wire.len - 1], trunc_idx);
    let _ = ok_trunc;
    var single: u8[..64] = [];
    assert(quic::encode_add_address_frame(1, ip4[..], 1234, single));
    var bad_i: i64 = 0;
    let _, ok_bad = quic::decode_frame_cursor(single[..single.len - 2], bad_i);
    assert(!ok_bad && bad_i == 0);
}

fn make_rpk_spki(seed: const u8[32]&, out_spki: u8[44]&) {
    let pfx: u8[12] = [0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00];
    let pk = core::ed25519_public_key(seed);
    for i in 12 { out_spki[i] = pfx[i]; }
    for i in 32 { out_spki[12 + i] = pk[i]; }
}

struct QadNatStats {
    cli_cid:     u64      = 0,
    srv_cid:     u64      = 0,
    cli_hs:      bool     = false,
    srv_hs:      bool     = false,
    obs_count:   u32      = 0,
    obs_seq:     u64      = 0,
    obs_ip:      u8[..64] = [],
    obs_port:    u16      = 0,
    add_count:   u32      = 0,
    add_seq:     u64      = 0,
    add_ip:      u8[..64] = [],
    add_port:    u16      = 0,
    reach_count: u32      = 0,
    reach_round: u64      = 0,
    reach_ip:    u8[..64] = [],
    reach_port:  u16      = 0,
    rem_count:   u32      = 0,
    rem_seq:     u64      = 0,
    migrated:    u32      = 0,
    closed:      bool     = false,
    close_err:   u64      = 0,
}

fn drain_qad_events(ep: quic::QuicEndpoint&, st: QadNatStats&, is_srv: bool) {
    var ev = quic::QuicEndpointEvent { .. };
    while quic::quic_endpoint_poll_event(ep, ev) {
        if ev.kind == quic::QuicEndpointEventKind.HandshakeComplete {
            if is_srv {
                st.srv_hs = true;
                st.srv_cid = ev.conn_id;
            } else {
                st.cli_hs = true;
                st.cli_cid = ev.conn_id;
            }
        } else if ev.kind == quic::QuicEndpointEventKind.ObservedAddress {
            st.obs_count += 1;
            st.obs_seq = ev.stream_id;
            let _ = st.obs_ip.try_set(ev.peer_ip[..]);
            st.obs_port = ev.peer_port;
        } else if ev.kind == quic::QuicEndpointEventKind.NatAddAddress {
            st.add_count += 1;
            st.add_seq = ev.stream_id;
            let _ = st.add_ip.try_set(ev.peer_ip[..]);
            st.add_port = ev.peer_port;
        } else if ev.kind == quic::QuicEndpointEventKind.NatReachOut {
            st.reach_count += 1;
            st.reach_round = ev.stream_id;
            let _ = st.reach_ip.try_set(ev.peer_ip[..]);
            st.reach_port = ev.peer_port;
        } else if ev.kind == quic::QuicEndpointEventKind.NatRemoveAddress {
            st.rem_count += 1;
            st.rem_seq = ev.stream_id;
        } else if ev.kind == quic::QuicEndpointEventKind.PathMigrated {
            st.migrated += 1;
        } else if ev.kind == quic::QuicEndpointEventKind.ConnectionClosed {
            st.closed = true;
            st.close_err = ev.error_code;
        }
    }
}

fn pump_pair_no_cli_poll(
    ep_c:   quic::QuicEndpoint&,
    ep_s:   quic::QuicEndpoint&,
    st_s:   QadNatStats&,
    now_ns: u64&,
) {
    var pkt:     u8[..1500] = [];
    var tx_ip:   u8[..64]   = [];
    var tx_port: u16        = 0;
    for _ in 12 {
        var moved = false;
        while quic::quic_endpoint_poll_transmit(ep_c, now_ns, pkt, tx_ip, tx_port) {
            moved = true;
            let _ = quic::quic_endpoint_feed_datagram(ep_s, pkt[..], "127.0.0.1", 5001, now_ns);
        }
        while quic::quic_endpoint_poll_transmit(ep_s, now_ns, pkt, tx_ip, tx_port) {
            moved = true;
            let _ = quic::quic_endpoint_feed_datagram(ep_c, pkt[..], "127.0.0.2", 5002, now_ns);
        }
        drain_qad_events(ep_s, st_s, true);
        now_ns += 5000000;
        if !moved { break; }
    }
}

fn pump_pair_qad(
    ep_c:     quic::QuicEndpoint&,
    st_c:     QadNatStats&,
    ep_s:     quic::QuicEndpoint&,
    st_s:     QadNatStats&,
    now_ns:   u64&,
    cli_ip:   const u8[:] = "127.0.0.1",
    cli_port: u16         = 5001,
    srv_ip:   const u8[:] = "127.0.0.2",
    srv_port: u16         = 5002,
) {
    var pkt:     u8[..1500] = [];
    var tx_ip:   u8[..64]   = [];
    var tx_port: u16        = 0;
    for _ in 40 {
        var moved = false;
        while quic::quic_endpoint_poll_transmit(ep_c, now_ns, pkt, tx_ip, tx_port) {
            moved = true;
            let _ = quic::quic_endpoint_feed_datagram(ep_s, pkt[..], cli_ip, cli_port, now_ns);
        }
        while quic::quic_endpoint_poll_transmit(ep_s, now_ns, pkt, tx_ip, tx_port) {
            moved = true;
            let _ = quic::quic_endpoint_feed_datagram(ep_c, pkt[..], srv_ip, srv_port, now_ns);
        }
        drain_qad_events(ep_c, st_c, false);
        drain_qad_events(ep_s, st_s, true);
        now_ns += 5000000;
        if !moved { break; }
    }
}

fn test_live_endpoint_qad_and_nat_exchange() {
    let seed_c: u8[32] = [0x1A; 32];
    let seed_s: u8[32] = [0x2B; 32];
    var spki_c: u8[44] = [0; 44];
    var spki_s: u8[44] = [0; 44];
    make_rpk_spki(seed_c, spki_c);
    make_rpk_spki(seed_s, spki_s);

    var cfg_c = quic::QuicEndpointConfig {
        accept_incoming:           false,
        max_conns:                 4,
        idle_timeout_ms:           5000,
        enable_address_discovery:  true,
        address_discovery_mode:    2,
        nat_traversal_concurrency: 4,
        ..
    };
    var cfg_s = quic::QuicEndpointConfig {
        accept_incoming:           true,
        max_conns:                 4,
        idle_timeout_ms:           5000,
        enable_address_discovery:  true,
        address_discovery_mode:    2,
        nat_traversal_concurrency: 4,
        default_creds: quic::QuicEndpointCreds {
            kind:        quic::QuicEndpointCredsKind.Rpk,
            priv_seed:   seed_s,
            client_auth: tls::QuicClientAuthMode.RequireRawPublicKey,
            ..
        },
        ..
    };
    assert(cfg_s.alpn_wire.try_set(ALPN_IROH_QAD) && cfg_s.default_creds.spki_der.try_set(spki_s[..]));

    var ep_c, ok_c = quic::quic_endpoint_open(cfg_c);
    var ep_s, ok_s = quic::quic_endpoint_open(cfg_s);
    assert(ok_c && ok_s);
    defer quic::quic_endpoint_close(ep_c);
    defer quic::quic_endpoint_close(ep_s);

    var tls_cli = tls::ClientHandshakeConfig {
        client_priv_seed: seed_c,
        sni_mode:         tls::TlsSniMode.Omit,
        server_cert_type: tls::CertificateType.RawPublicKey,
        client_cert_type: tls::CertificateType.RawPublicKey,
        verify_mode:      tls::QuicClientVerifyMode.VerifyRawPublicKeyMatch,
        ..
    };
    assert(tls_cli.client_cert_der.try_set(spki_c[..]) && tls_cli.expected_peer_spki.try_set(spki_s[..]));

    var now_ns: u64 = 1000000000;
    let cid_c, ok_d = quic::quic_endpoint_dial(ep_c, "127.0.0.2", 5002, ALPN_IROH_QAD, tls_cli, now_ns);
    assert(ok_d && cid_c > 0);

    var st_c = QadNatStats { .. };
    var st_s = QadNatStats { .. };
    pump_pair_qad(ep_c, st_c, ep_s, st_s, now_ns);
    assert(st_c.cli_hs && st_s.srv_hs && st_c.cli_cid == cid_c && st_s.srv_cid > 0);

    // Exchange OBSERVED_ADDRESS, ADD_ADDRESS, REACH_OUT, REMOVE_ADDRESS, and PATH_CHALLENGE probe.
    assert(quic::quic_endpoint_send_observed_address(ep_s, st_s.srv_cid, 1, "198.51.100.42", 55443));
    assert(quic::quic_endpoint_send_add_address(ep_s, st_s.srv_cid, 2, "192.0.2.10", 4433));
    assert(quic::quic_endpoint_send_reach_out(ep_c, cid_c, 0, "192.0.2.10", 4433));
    assert(quic::quic_endpoint_send_remove_address(ep_s, st_s.srv_cid, 2));

    pump_pair_qad(ep_c, st_c, ep_s, st_s, now_ns);
    assert(st_c.obs_count == 1 && st_c.obs_seq == 1 && st_c.obs_ip[..] == "198.51.100.42" && st_c.obs_port == 55443);
    assert(st_c.add_count == 1 && st_c.add_seq == 2 && st_c.add_ip[..] == "192.0.2.10" && st_c.add_port == 4433);
    assert(st_s.reach_count == 1 && st_s.reach_round == 0 && st_s.reach_ip[..] == "192.0.2.10" && st_s.reach_port == 4433);
    assert(st_c.rem_count == 1 && st_c.rem_seq == 2);

    // Explicit path probe on candidate IP succeeds and triggers PathMigrated without dropping connection.
    assert(quic::quic_endpoint_probe_path(ep_c, cid_c, "127.0.0.3", 5003));
    pump_pair_qad(ep_c, st_c, ep_s, st_s, now_ns, "127.0.0.99", 5999, "127.0.0.3", 5003);
    assert(st_c.migrated >= 1);

    // Coalesce repeated unpolled OBSERVED_ADDRESS updates & cap per-connection NAT events at 16.
    st_c.obs_count = 0;
    assert(quic::quic_endpoint_send_observed_address(ep_s, st_s.srv_cid, 10, "198.51.100.42", 55443));
    pump_pair_no_cli_poll(ep_c, ep_s, st_s, now_ns);
    assert(quic::quic_endpoint_send_observed_address(ep_s, st_s.srv_cid, 11, "198.51.100.42", 55444));
    pump_pair_no_cli_poll(ep_c, ep_s, st_s, now_ns);
    drain_qad_events(ep_c, st_c, false);
    assert(st_c.obs_count == 1 && st_c.obs_seq == 11 && st_c.obs_port == 55444);

    st_c.rem_count = 0;
    for b in 3 {
        for j in 8 {
            let seq_n = ((b * 8 + j) + 100) as u64;
            assert(quic::quic_endpoint_send_remove_address(ep_s, st_s.srv_cid, seq_n));
        }
        pump_pair_no_cli_poll(ep_c, ep_s, st_s, now_ns);
    }
    drain_qad_events(ep_c, st_c, false);
    assert(st_c.rem_count == 16);

    // Draining restored quota: another REMOVE_ADDRESS now delivers cleanly.
    assert(quic::quic_endpoint_send_remove_address(ep_s, st_s.srv_cid, 999));
    pump_pair_qad(ep_c, st_c, ep_s, st_s, now_ns, "127.0.0.1", 5001, "127.0.0.3", 5003);
    assert(st_c.rem_count == 17 && st_c.rem_seq == 999);
}

fn test_unnegotiated_qad_and_nat_rejected() {
    let seed_c: u8[32] = [0x3A; 32];
    let seed_s: u8[32] = [0x4B; 32];
    var spki_c: u8[44] = [0; 44];
    var spki_s: u8[44] = [0; 44];
    make_rpk_spki(seed_c, spki_c);
    make_rpk_spki(seed_s, spki_s);

    var cfg_c = quic::QuicEndpointConfig {
        accept_incoming:           false,
        max_conns:                 4,
        idle_timeout_ms:           5000,
        enable_address_discovery:  false,
        nat_traversal_concurrency: 0,
        ..
    };
    var cfg_s = quic::QuicEndpointConfig {
        accept_incoming:           true,
        max_conns:                 4,
        idle_timeout_ms:           5000,
        enable_address_discovery:  true,
        address_discovery_mode:    2,
        nat_traversal_concurrency: 4,
        default_creds: quic::QuicEndpointCreds {
            kind:        quic::QuicEndpointCredsKind.Rpk,
            priv_seed:   seed_s,
            client_auth: tls::QuicClientAuthMode.RequireRawPublicKey,
            ..
        },
        ..
    };
    assert(cfg_s.alpn_wire.try_set(ALPN_IROH_QAD) && cfg_s.default_creds.spki_der.try_set(spki_s[..]));

    var ep_c, ok_c = quic::quic_endpoint_open(cfg_c);
    var ep_s, ok_s = quic::quic_endpoint_open(cfg_s);
    assert(ok_c && ok_s);
    defer quic::quic_endpoint_close(ep_c);
    defer quic::quic_endpoint_close(ep_s);

    var tls_cli = tls::ClientHandshakeConfig {
        client_priv_seed: seed_c,
        sni_mode:         tls::TlsSniMode.Omit,
        server_cert_type: tls::CertificateType.RawPublicKey,
        client_cert_type: tls::CertificateType.RawPublicKey,
        verify_mode:      tls::QuicClientVerifyMode.VerifyRawPublicKeyMatch,
        ..
    };
    assert(tls_cli.client_cert_der.try_set(spki_c[..]) && tls_cli.expected_peer_spki.try_set(spki_s[..]));

    var now_ns: u64 = 2000000000;
    let cid_c, ok_d = quic::quic_endpoint_dial(ep_c, "127.0.0.2", 5002, ALPN_IROH_QAD, tls_cli, now_ns);
    assert(ok_d && cid_c > 0);
    var st_c = QadNatStats { .. };
    var st_s = QadNatStats { .. };
    pump_pair_qad(ep_c, st_c, ep_s, st_s, now_ns);
    assert(st_c.cli_hs && st_s.srv_hs && !st_c.closed);

    assert(quic::quic_endpoint_send_observed_address(ep_s, st_s.srv_cid, 1, "198.51.100.42", 55443));
    pump_pair_qad(ep_c, st_c, ep_s, st_s, now_ns);
    assert(st_c.closed && st_c.close_err == rfc::QUIC_ERR_PROTOCOL_VIOLATION);
    assert(st_c.obs_count == 0);
}

fn main() {
    test_tp_qad_and_n0_nat_codecs();
    test_frame_wire_codecs();
    test_live_endpoint_qad_and_nat_exchange();
    test_unnegotiated_qad_and_nat_rejected();
    print("CHECK_QUIC_QAD_NAT_OK\n");
}

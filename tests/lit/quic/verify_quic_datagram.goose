// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Verification of RFC 9221 QUIC DATAGRAM extension (frames 0x30/0x31, TP 0x20,
// quic_endpoint_send_datagram, DatagramReceived event, and security bounds).
// RUN: goose build -O2 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s
// CHECK: CHECK_QUIC_DATAGRAM_OK

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace core = wing_core;
namespace tls = wing_tls;
namespace quic = wing_quic;
namespace rfc = wing_rfc;

const ALPN_DGRAM_P2P: const u8[:] = "\x09dgram/p2p";

fn make_dgram_rpk_spki(seed: const u8[32]&, out_spki: u8[44]&) {
    let pfx: u8[12] = [0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00];
    let pk = core::ed25519_public_key(seed);
    for i in 12 { out_spki[i] = pfx[i]; }
    for i in 32 { out_spki[12 + i] = pk[i]; }
}

struct DgramStats {
    cli_hs:    bool       = false,
    srv_hs:    bool       = false,
    cli_cid:   u64        = 0,
    srv_cid:   u64        = 0,
    rx_count:  u32        = 0,
    last_pid:  u64        = 0,
    last_len:  i64        = 0,
    last_data: u8[..1500] = [],
    closed:    bool       = false,
    close_err: u64        = 0,
}

fn drain_dgram_events(ep: quic::QuicEndpoint&, st: DgramStats&, is_srv: bool) {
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
        } else if ev.kind == quic::QuicEndpointEventKind.DatagramReceived {
            st.rx_count += 1;
            st.last_pid = ev.path_id;
            st.last_len = ev.data.len;
            let _ = st.last_data.try_set(ev.data[..]);
        } else if ev.kind == quic::QuicEndpointEventKind.ConnectionClosed {
            st.closed = true;
            st.close_err = ev.error_code;
        }
    }
}

fn pump_dgram_pair(
    ep_c:     quic::QuicEndpoint&,
    st_c:     DgramStats&,
    ep_s:     quic::QuicEndpoint&,
    st_s:     DgramStats&,
    now_ns:   u64&,
    poll_srv: bool = true,
) {
    var pkt:     u8[..1500] = [];
    var tx_ip:   u8[..64]   = [];
    var tx_port: u16        = 0;
    for _ in 40 {
        var moved = false;
        while quic::quic_endpoint_poll_transmit(ep_c, now_ns, pkt, tx_ip, tx_port) {
            moved = true;
            let _ = quic::quic_endpoint_feed_datagram(ep_s, pkt[..], "127.0.0.1", 5101, now_ns);
        }
        while quic::quic_endpoint_poll_transmit(ep_s, now_ns, pkt, tx_ip, tx_port) {
            moved = true;
            let _ = quic::quic_endpoint_feed_datagram(ep_c, pkt[..], "127.0.0.2", 5102, now_ns);
        }
        drain_dgram_events(ep_c, st_c, false);
        if poll_srv { drain_dgram_events(ep_s, st_s, true); }
        now_ns += 5000000;
        if !moved { break; }
    }
}

fn test_datagram_tp_and_frame_codecs() {
    var tp = quic::QuicTransportParams {
        original_destination_connection_id: [0x11, 0x22, 0x33, 0x44],
        initial_source_connection_id:       [0x55, 0x66, 0x77, 0x88],
        max_datagram_frame_size:            1200,
        ..
    };
    var enc: u8[..256] = [];
    assert(quic::encode_transport_params(tp, true, enc));
    let dec, ok_tp = quic::decode_transport_params(enc[..], true);
    assert(ok_tp && dec.max_datagram_frame_size == 1200);

    var wire: u8[..128] = [];
    assert(quic::encode_datagram_frame("hello", wire, true));
    assert(quic::encode_datagram_frame("", wire, true));
    var idx: i64 = 0;
    let f1, ok1 = quic::decode_frame_cursor(wire[..], idx);
    assert(ok1 && f1.frame_type == quic::QuicFrameType.Datagram && core::ct_eq_bytes(f1.payload, "hello"));
    let f2, ok2 = quic::decode_frame_cursor(wire[..], idx);
    assert(ok2 && f2.frame_type == quic::QuicFrameType.Datagram && f2.payload.len == 0 && idx == wire.len);

    var raw_0x30: u8[..32] = [];
    assert(quic::encode_datagram_frame("tail", raw_0x30, false));
    var idx0: i64 = 0;
    let f0, ok0 = quic::decode_frame_cursor(raw_0x30[..], idx0);
    assert(ok0 && f0.frame_type == quic::QuicFrameType.Datagram && core::ct_eq_bytes(f0.payload, "tail"));

    var bad_i: i64 = 0;
    let _, ok_trunc = quic::decode_frame_cursor(wire[..4], bad_i);
    assert(!ok_trunc && bad_i == 0);
}

fn setup_dgram_rpk_endpoints(
    seed_c:      const u8[32]&,
    seed_s:      const u8[32]&,
    cli_max_dg:  u64,
    srv_max_dg:  u64,
    out_ep_c:    quic::QuicEndpoint&,
    out_ep_s:    quic::QuicEndpoint&,
    out_tls_cli: tls::ClientHandshakeConfig&,
) {
    var spki_c: u8[44] = [0; 44];
    var spki_s: u8[44] = [0; 44];
    make_dgram_rpk_spki(seed_c, spki_c);
    make_dgram_rpk_spki(seed_s, spki_s);

    var cfg_c = quic::QuicEndpointConfig {
        accept_incoming:         false,
        max_conns:               4,
        idle_timeout_ms:         5000,
        max_datagram_frame_size: cli_max_dg,
        ..
    };
    var cfg_s = quic::QuicEndpointConfig {
        accept_incoming:         true,
        max_conns:               4,
        idle_timeout_ms:         5000,
        max_datagram_frame_size: srv_max_dg,
        default_creds: quic::QuicEndpointCreds {
            kind:        quic::QuicEndpointCredsKind.Rpk,
            priv_seed:   seed_s,
            client_auth: tls::QuicClientAuthMode.RequireRawPublicKey,
            ..
        },
        ..
    };
    assert(cfg_s.alpn_wire.try_set(ALPN_DGRAM_P2P) && cfg_s.default_creds.spki_der.try_set(spki_s[..]));
    var ok_c = false;
    var ok_s = false;
    out_ep_c, ok_c = quic::quic_endpoint_open(cfg_c);
    out_ep_s, ok_s = quic::quic_endpoint_open(cfg_s);
    assert(ok_c && ok_s);

    out_tls_cli = tls::ClientHandshakeConfig {
        client_priv_seed: seed_c,
        sni_mode:         tls::TlsSniMode.Omit,
        server_cert_type: tls::CertificateType.RawPublicKey,
        client_cert_type: tls::CertificateType.RawPublicKey,
        verify_mode:      tls::QuicClientVerifyMode.VerifyRawPublicKeyMatch,
        ..
    };
    assert(out_tls_cli.client_cert_der.try_set(spki_c[..]) && out_tls_cli.expected_peer_spki.try_set(spki_s[..]));
}

fn test_live_endpoint_datagram_exchange() {
    let seed_c: u8[32] = [0x11; 32];
    let seed_s: u8[32] = [0x22; 32];
    var ep_c = quic::QuicEndpoint { .. };
    var ep_s = quic::QuicEndpoint { .. };
    var tls_cli = tls::ClientHandshakeConfig { .. };
    setup_dgram_rpk_endpoints(seed_c, seed_s, 1200, 1200, ep_c, ep_s, tls_cli);
    defer quic::quic_endpoint_close(ep_c);
    defer quic::quic_endpoint_close(ep_s);

    var now_ns: u64 = 1000000000;
    let cid_c, ok_d = quic::quic_endpoint_dial(ep_c, "127.0.0.2", 5102, ALPN_DGRAM_P2P, tls_cli, now_ns);
    assert(ok_d && cid_c > 0);
    var st_c = DgramStats { .. };
    var st_s = DgramStats { .. };
    pump_dgram_pair(ep_c, st_c, ep_s, st_s, now_ns);
    assert(st_c.cli_hs && st_s.srv_hs && st_c.cli_cid == cid_c && st_s.srv_cid > 0);

    // Client -> Server: non-empty, empty (0-length), and second datagram.
    assert(quic::quic_endpoint_send_datagram(ep_c, cid_c, "hello-dgram-1"));
    assert(quic::quic_endpoint_send_datagram(ep_c, cid_c, ""));
    pump_dgram_pair(ep_c, st_c, ep_s, st_s, now_ns);
    assert(st_s.rx_count == 2 && st_s.last_pid == 0 && st_s.last_len == 0);

    assert(quic::quic_endpoint_send_datagram(ep_c, cid_c, "hello-dgram-2"));
    assert(quic::quic_endpoint_send_datagram(ep_s, st_s.srv_cid, "srv-pong-datagram"));
    pump_dgram_pair(ep_c, st_c, ep_s, st_s, now_ns);
    assert(st_s.rx_count == 3 && core::ct_eq_bytes(st_s.last_data[..], "hello-dgram-2"));
    assert(st_c.rx_count == 1 && st_c.last_pid == 0 && core::ct_eq_bytes(st_c.last_data[..], "srv-pong-datagram"));

    // Oversized against peer max_datagram_frame_size (1200) and invalid path ID rejected.
    var huge: u8[..1300] = [];
    for _ in 1250 { let _ = huge.try_push(0x41); }
    assert(!quic::quic_endpoint_send_datagram(ep_c, cid_c, huge[..]));
    assert(!quic::quic_endpoint_send_datagram(ep_c, cid_c, "bad-path", 1));
}

fn test_datagram_tp_bounds_caps_and_rejection() {
    // 1. Exact TP 0x20 boundary (5 bytes -> 0x30 + "ping" fits; 5-byte payload rejected) & unnegotiated peer.
    let seed_c: u8[32] = [0x33; 32];
    let seed_s: u8[32] = [0x44; 32];
    var ep_c = quic::QuicEndpoint { .. };
    var ep_s = quic::QuicEndpoint { .. };
    var tls_cli = tls::ClientHandshakeConfig { .. };
    setup_dgram_rpk_endpoints(seed_c, seed_s, 5, 0, ep_c, ep_s, tls_cli);
    defer quic::quic_endpoint_close(ep_c);
    defer quic::quic_endpoint_close(ep_s);

    var now_ns: u64 = 2000000000;
    let cid_c, ok_d = quic::quic_endpoint_dial(ep_c, "127.0.0.2", 5102, ALPN_DGRAM_P2P, tls_cli, now_ns);
    assert(ok_d);
    var st_c = DgramStats { .. };
    var st_s = DgramStats { .. };
    pump_dgram_pair(ep_c, st_c, ep_s, st_s, now_ns);
    assert(st_c.cli_hs && st_s.srv_hs);

    // Client cannot send because server TP 0x20 == 0; server CAN send 4-byte "ping" (1+4 == 5 via 0x30).
    assert(!quic::quic_endpoint_send_datagram(ep_c, cid_c, "x"));
    assert(!quic::quic_endpoint_send_datagram(ep_s, st_s.srv_cid, "pings"));
    assert(quic::quic_endpoint_send_datagram(ep_s, st_s.srv_cid, "ping"));
    pump_dgram_pair(ep_c, st_c, ep_s, st_s, now_ns);
    assert(st_c.rx_count == 1 && core::ct_eq_bytes(st_c.last_data[..], "ping"));

    // Simulate lost datagram packet -> PTO sets ping_probe_pending -> PING must precede 0x30.
    assert(quic::quic_endpoint_send_datagram(ep_s, st_s.srv_cid, "drop"));
    var drop_pkt:  u8[..1500] = [];
    var drop_ip:   u8[..64]   = [];
    var drop_port: u16        = 0;
    assert(quic::quic_endpoint_poll_transmit(ep_s, now_ns, drop_pkt, drop_ip, drop_port));
    let pto_dl = quic::quic_endpoint_next_timeout_ns(ep_s);
    assert(pto_dl > 0);
    now_ns = pto_dl + 1000;
    quic::quic_endpoint_on_timeout(ep_s, now_ns);
    assert(quic::quic_endpoint_send_datagram(ep_s, st_s.srv_cid, "ping"));
    pump_dgram_pair(ep_c, st_c, ep_s, st_s, now_ns);
    assert(st_c.rx_count == 2 && !st_c.closed && core::ct_eq_bytes(st_c.last_data[..], "ping"));

    // 2. Bounded TX queue (cap 16) and bounded unpolled DatagramReceived event queue (cap 32).
    let seed_c2: u8[32] = [0x55; 32];
    let seed_s2: u8[32] = [0x66; 32];
    var ep_c2 = quic::QuicEndpoint { .. };
    var ep_s2 = quic::QuicEndpoint { .. };
    var tls_c2 = tls::ClientHandshakeConfig { .. };
    setup_dgram_rpk_endpoints(seed_c2, seed_s2, 1200, 1200, ep_c2, ep_s2, tls_c2);
    defer quic::quic_endpoint_close(ep_c2);
    defer quic::quic_endpoint_close(ep_s2);
    let cid_c2, ok_d2 = quic::quic_endpoint_dial(ep_c2, "127.0.0.2", 5102, ALPN_DGRAM_P2P, tls_c2, now_ns);
    assert(ok_d2);
    var st_c2 = DgramStats { .. };
    var st_s2 = DgramStats { .. };
    pump_dgram_pair(ep_c2, st_c2, ep_s2, st_s2, now_ns);

    for _ in 16 { assert(quic::quic_endpoint_send_datagram(ep_c2, cid_c2, "q")); }
    assert(!quic::quic_endpoint_send_datagram(ep_c2, cid_c2, "q-overflow"));
    pump_dgram_pair(ep_c2, st_c2, ep_s2, st_s2, now_ns, false);

    for _ in 16 { assert(quic::quic_endpoint_send_datagram(ep_c2, cid_c2, "q")); }
    pump_dgram_pair(ep_c2, st_c2, ep_s2, st_s2, now_ns, false);
    for _ in 6 { assert(quic::quic_endpoint_send_datagram(ep_c2, cid_c2, "q")); }
    pump_dgram_pair(ep_c2, st_c2, ep_s2, st_s2, now_ns, false);
    drain_dgram_events(ep_s2, st_s2, true);
    assert(st_s2.rx_count == 32);

    assert(quic::quic_endpoint_send_datagram(ep_c2, cid_c2, "after-drain"));
    pump_dgram_pair(ep_c2, st_c2, ep_s2, st_s2, now_ns);
    assert(st_s2.rx_count == 33 && core::ct_eq_bytes(st_s2.last_data[..], "after-drain"));

    // 3. Direct session guard rejects unnegotiated or oversized inbound DATAGRAM with PROTOCOL_VIOLATION.
    var conn = quic::new_server_connection([0xAA; 8]);
    conn.state = quic::QuicConnState.Established;
    conn.local_max_datagram_frame_size = 5;
    var bad_dg: u8[..16] = [];
    assert(quic::encode_datagram_frame("toolong", bad_dg, true));
    let res = quic::process_payload(conn, bad_dg[..], quic::QuicHeaderType.OneRtt, 1000);
    assert(!res.handled && conn.close_code == rfc::QUIC_ERR_PROTOCOL_VIOLATION);
}

fn test_datagram_min_size_empty_0x30() {
    // Regression: peer_max_datagram_frame_size == 1 with empty "" emits [0x00, 0x30], no trailing PADDING.
    let seed_c: u8[32] = [0x77; 32];
    let seed_s: u8[32] = [0x88; 32];
    var ep_c = quic::QuicEndpoint { .. };
    var ep_s = quic::QuicEndpoint { .. };
    var tls_cli = tls::ClientHandshakeConfig { .. };
    setup_dgram_rpk_endpoints(seed_c, seed_s, 1, 0, ep_c, ep_s, tls_cli);
    defer quic::quic_endpoint_close(ep_c);
    defer quic::quic_endpoint_close(ep_s);

    var now_ns: u64 = 3000000000;
    let cid_c, ok_d = quic::quic_endpoint_dial(ep_c, "127.0.0.2", 5102, ALPN_DGRAM_P2P, tls_cli, now_ns);
    assert(ok_d && cid_c > 0);
    var st_c = DgramStats { .. };
    var st_s = DgramStats { .. };
    pump_dgram_pair(ep_c, st_c, ep_s, st_s, now_ns);
    assert(st_c.cli_hs && st_s.srv_hs);

    assert(!quic::quic_endpoint_send_datagram(ep_s, st_s.srv_cid, "a"));
    assert(quic::quic_endpoint_send_datagram(ep_s, st_s.srv_cid, ""));
    pump_dgram_pair(ep_c, st_c, ep_s, st_s, now_ns);
    assert(st_c.rx_count == 1 && st_c.last_len == 0 && !st_c.closed);
}

fn main() {
    test_datagram_tp_and_frame_codecs();
    test_live_endpoint_datagram_exchange();
    test_datagram_tp_bounds_caps_and_rejection();
    test_datagram_min_size_empty_0x30();
    print("CHECK_QUIC_DATAGRAM_OK\n");
}

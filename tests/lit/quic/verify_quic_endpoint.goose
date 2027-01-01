// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Verification of bidirectional sans-IO QuicEndpoint: concurrent mutual dial/accept over
// mutual Ed25519 RPK, single CID namespace, stream ID parity, and bidi/uni data exchange.
// RUN: goose build -O2 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s
// CHECK: CHECK_QUIC_ENDPOINT_OK

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace core = wing_core;
namespace tls = wing_tls;
namespace quic = wing_quic;

const ALPN_IROH_P2P: const u8[:] = "\x08iroh/p2p";

const ED25519_SPKI_PFX: const u8[12] = [
    0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00,
];

struct EpTestStats {
    cli_hs:        bool       = false,
    srv_hs:        bool       = false,
    cli_cid:       u64        = 0,
    srv_cid:       u64        = 0,
    need_cred:     u32        = 0,
    need_cred_cid: u64        = 0,
    closed:        u32        = 0,
    cli_closed:    bool       = false,
    srv_closed:    bool       = false,
    cli_err:       u64        = 0,
    srv_err:       u64        = 0,
    cli_has_alert: bool       = false,
    srv_has_alert: bool       = false,
    cli_alert:     tls::Alert = tls::Alert.InternalError,
    srv_alert:     tls::Alert = tls::Alert.InternalError,
    rx_stream:     u64        = 0,
    rx_fin:        bool       = false,
    rx_buf:        u8[..64]   = [],
    reset_count:   u32        = 0,
    reset_stream:  u64        = 0,
    reset_err:     u64        = 0,
}

fn make_ed25519_spki(seed: const u8[32]&, out_spki: u8[44]&) {
    let pk = core::ed25519_public_key(seed);
    for i in 12 { out_spki[i] = ED25519_SPKI_PFX[i]; }
    for i in 32 { out_spki[12 + i] = pk[i]; }
}

fn make_rpk_ep_config(seed: const u8[32]&, spki: const u8[44]&) -> quic::QuicEndpointConfig {
    var creds = quic::QuicEndpointCreds {
        kind:        quic::QuicEndpointCredsKind.Rpk,
        priv_seed:   seed,
        client_auth: tls::QuicClientAuthMode.RequireRawPublicKey,
        ..
    };
    assert(creds.spki_der.try_set(spki[..]));
    var cfg = quic::QuicEndpointConfig {
        accept_incoming: true,
        max_conns:       16,
        idle_timeout_ms: 30000,
        default_creds:   creds,
        ..
    };
    assert(cfg.alpn_wire.try_set(ALPN_IROH_P2P));
    return cfg;
}

fn make_rpk_tls_cfg(
    local_seed: const u8[32]&,
    local_spki: const u8[44]&,
    peer_spki:  const u8[44]&,
) -> tls::ClientHandshakeConfig {
    var cfg = tls::ClientHandshakeConfig {
        client_priv_seed: local_seed,
        sni_mode:         tls::TlsSniMode.Omit,
        server_cert_type: tls::CertificateType.RawPublicKey,
        client_cert_type: tls::CertificateType.RawPublicKey,
        verify_mode:      tls::QuicClientVerifyMode.VerifyRawPublicKeyMatch,
        ..
    };
    assert(cfg.client_cert_der.try_set(local_spki[..]));
    assert(cfg.expected_peer_spki.try_set(peer_spki[..]));
    return cfg;
}

fn drain_ep_events(
    ep:    quic::QuicEndpoint&,
    stats: EpTestStats&,
) {
    var ev = quic::QuicEndpointEvent { .. };
    while quic::quic_endpoint_poll_event(ep, ev) {
        if ev.kind == quic::QuicEndpointEventKind.NeedCredentials {
            stats.need_cred += 1;
            stats.need_cred_cid = ev.conn_id;
        } else if ev.kind == quic::QuicEndpointEventKind.HandshakeComplete {
            if ev.is_client {
                stats.cli_hs = true;
                stats.cli_cid = ev.conn_id;
            } else {
                stats.srv_hs = true;
                stats.srv_cid = ev.conn_id;
            }
        } else if ev.kind == quic::QuicEndpointEventKind.StreamReadable {
            var tmp: u8[64] = [0; 64];
            var fin = false;
            let n = quic::quic_endpoint_stream_read_into(ep, ev.conn_id, ev.stream_id, tmp[..], fin);
            if n >= 0 {
                assert(n <= tmp.len);
                stats.rx_stream = ev.stream_id;
                stats.rx_fin = fin;
                let _ = stats.rx_buf.try_set(tmp[..n]);
            }
        } else if ev.kind == quic::QuicEndpointEventKind.StreamReset {
            stats.reset_count += 1;
            stats.reset_stream = ev.stream_id;
            stats.reset_err = ev.error_code;
        } else if ev.kind == quic::QuicEndpointEventKind.ConnectionClosed {
            stats.closed += 1;
            if ev.is_client {
                stats.cli_closed = true;
                stats.cli_err = ev.error_code;
                stats.cli_has_alert = ev.has_tls_alert;
                stats.cli_alert = ev.tls_alert;
            } else {
                stats.srv_closed = true;
                stats.srv_err = ev.error_code;
                stats.srv_has_alert = ev.has_tls_alert;
                stats.srv_alert = ev.tls_alert;
            }
        }
    }
}

fn pump_sansio_pair(
    ep_a:    quic::QuicEndpoint&,
    st_a:    EpTestStats&,
    ip_a:    const u8[:],
    port_a:  u16,
    ep_b:    quic::QuicEndpoint&,
    st_b:    EpTestStats&,
    ip_b:    const u8[:],
    port_b:  u16,
    now_ns:  u64&,
    max_rnd: i32 = 64,
) {
    let a_addr, ok_a = quic::wire_addr_from_text(ip_a, port_a);
    let b_addr, ok_b = quic::wire_addr_from_text(ip_b, port_b);
    assert(ok_a && ok_b);
    var pkt: u8[1500] = [0; 1500];

    for _ in max_rnd {
        var moved = false;
        var peer = quic::QuicWireAddr { .. };
        while true {
            let n = quic::quic_endpoint_poll_transmit_addr_into(ep_a, now_ns, pkt[..], peer);
            if n == 0 { break; }
            assert(n > 0 && n <= pkt.len);
            assert(quic::wire_addr_eq(peer, b_addr));
            let _ = quic::quic_endpoint_feed_datagram_addr(ep_b, pkt[..n], a_addr, now_ns);
            moved = true;
        }
        while true {
            let n = quic::quic_endpoint_poll_transmit_addr_into(ep_b, now_ns, pkt[..], peer);
            if n == 0 { break; }
            assert(n > 0 && n <= pkt.len);
            assert(quic::wire_addr_eq(peer, a_addr));
            let _ = quic::quic_endpoint_feed_datagram_addr(ep_a, pkt[..n], b_addr, now_ns);
            moved = true;
        }
        drain_ep_events(ep_a, st_a);
        drain_ep_events(ep_b, st_b);
        now_ns += 1000000;
        if !moved { break; }
    }
}
fn verify_peer_identity_and_alpn(
    ep:        const quic::QuicEndpoint&,
    conn_id:   u64,
    want_spki: const u8[44]&,
) {
    let spki = quic::quic_endpoint_peer_spki(ep, conn_id);
    assert(spki.len == 44 && core::ct_eq_bytes(spki[..], want_spki[..]));
    let alpn = quic::quic_endpoint_negotiated_alpn(ep, conn_id);
    assert(core::ct_eq_bytes(alpn[..], "iroh/p2p"));
    assert(quic::quic_endpoint_peer_tp(ep, conn_id).len > 0);
}

fn verify_stream_transfer(
    sender:    quic::QuicEndpoint&,
    st_s:      EpTestStats&,
    s_ip:      const u8[:],
    s_port:    u16,
    s_cid:     u64,
    receiver:  quic::QuicEndpoint&,
    st_r:      EpTestStats&,
    r_ip:      const u8[:],
    r_port:    u16,
    r_cid:     u64,
    stream_id: u64,
    payload:   const u8[:],
    now_ns:    u64&,
) {
    st_r.rx_buf.clear();
    st_r.rx_fin = false;
    let written, ok_w = quic::quic_endpoint_stream_write(sender, s_cid, stream_id, payload, true);
    assert(ok_w && written == payload.len);
    pump_sansio_pair(sender, st_s, s_ip, s_port, receiver, st_r, r_ip, r_port, now_ns);
    assert(st_r.rx_stream == stream_id && st_r.rx_fin);
    assert(core::ct_eq_bytes(st_r.rx_buf[..], payload));
    let _ = r_cid;
}

fn test_concurrent_mutual_dial_and_parity() {
    let seed_a: u8[32] = [0x11; 32];
    let seed_b: u8[32] = [0x22; 32];
    var spki_a: u8[44] = [0; 44];
    var spki_b: u8[44] = [0; 44];
    make_ed25519_spki(seed_a, spki_a);
    make_ed25519_spki(seed_b, spki_b);

    let cfg_a = make_rpk_ep_config(seed_a, spki_a);
    let cfg_b = make_rpk_ep_config(seed_b, spki_b);
    var ep_a, ok_a = quic::quic_endpoint_open(cfg_a);
    var ep_b, ok_b = quic::quic_endpoint_open(cfg_b);
    assert(ok_a && ok_b);
    defer quic::quic_endpoint_close(ep_a);
    defer quic::quic_endpoint_close(ep_b);

    var now_ns: u64 = 1000000000;
    let tls_ab = make_rpk_tls_cfg(seed_a, spki_a, spki_b);
    let tls_ba = make_rpk_tls_cfg(seed_b, spki_b, spki_a);
    let cid_a_cli, ok_da = quic::quic_endpoint_dial(
        ep_a, "::ffff:127.0.0.1", 4002, ALPN_IROH_P2P, tls_ab, now_ns,
    );
    let peer_b, ok_peer_b = quic::wire_addr_from_text("127.0.0.1", 4001);
    let cid_b_cli, ok_db = quic::quic_endpoint_dial_addr(
        ep_b, peer_b, ALPN_IROH_P2P, tls_ba, now_ns,
    );
    assert(ok_peer_b && ok_da && ok_db && cid_a_cli > 0 && cid_b_cli > 0);

    var st_a = EpTestStats { .. };
    var st_b = EpTestStats { .. };
    pump_sansio_pair(ep_a, st_a, "127.0.0.1", 4001, ep_b, st_b, "127.0.0.1", 4002, now_ns);

    assert(st_a.need_cred == 0 && st_b.need_cred == 0);
    assert(st_a.cli_hs && st_a.srv_hs && st_a.cli_cid == cid_a_cli && st_a.srv_cid > 0);
    assert(st_b.cli_hs && st_b.srv_hs && st_b.cli_cid == cid_b_cli && st_b.srv_cid > 0);
    assert(st_a.closed == 0 && st_b.closed == 0);

    verify_peer_identity_and_alpn(ep_a, st_a.cli_cid, spki_b);
    verify_peer_identity_and_alpn(ep_a, st_a.srv_cid, spki_b);
    verify_peer_identity_and_alpn(ep_b, st_b.cli_cid, spki_a);
    verify_peer_identity_and_alpn(ep_b, st_b.srv_cid, spki_a);

    // RFC 9000 Section 2.1: Client initiates even streams (0/4 bidi, 2/6 uni); server initiates odd (1/5, 3/7).
    let cli_b0, ok_cb0 = quic::quic_endpoint_open_bidi_stream(ep_a, st_a.cli_cid);
    let cli_b1, ok_cb1 = quic::quic_endpoint_open_bidi_stream(ep_a, st_a.cli_cid);
    let cli_u0, ok_cu0 = quic::quic_endpoint_open_uni_stream(ep_a, st_a.cli_cid);
    let cli_u1, ok_cu1 = quic::quic_endpoint_open_uni_stream(ep_a, st_a.cli_cid);
    assert(ok_cb0 && cli_b0 == 0 && ok_cb1 && cli_b1 == 4);
    assert(ok_cu0 && cli_u0 == 2 && ok_cu1 && cli_u1 == 6);

    let srv_b0, ok_sb0 = quic::quic_endpoint_open_bidi_stream(ep_b, st_b.srv_cid);
    let srv_b1, ok_sb1 = quic::quic_endpoint_open_bidi_stream(ep_b, st_b.srv_cid);
    let srv_u0, ok_su0 = quic::quic_endpoint_open_uni_stream(ep_b, st_b.srv_cid);
    let srv_u1, ok_su1 = quic::quic_endpoint_open_uni_stream(ep_b, st_b.srv_cid);
    assert(ok_sb0 && srv_b0 == 1 && ok_sb1 && srv_b1 == 5);
    assert(ok_su0 && srv_u0 == 3 && ok_su1 && srv_u1 == 7);

    // Client-initiated bidi echo (0) + server-initiated bidi echo (1) + uni (2, 3)
    verify_stream_transfer(ep_a, st_a, "127.0.0.1", 4001, st_a.cli_cid, ep_b, st_b, "127.0.0.1", 4002, st_b.srv_cid, 0, "ping-cli-0", now_ns);
    verify_stream_transfer(ep_b, st_b, "127.0.0.1", 4002, st_b.srv_cid, ep_a, st_a, "127.0.0.1", 4001, st_a.cli_cid, 0, "pong-srv-0", now_ns);
    verify_stream_transfer(ep_b, st_b, "127.0.0.1", 4002, st_b.srv_cid, ep_a, st_a, "127.0.0.1", 4001, st_a.cli_cid, 1, "ping-srv-1", now_ns);
    verify_stream_transfer(ep_a, st_a, "127.0.0.1", 4001, st_a.cli_cid, ep_b, st_b, "127.0.0.1", 4002, st_b.srv_cid, 1, "pong-cli-1", now_ns);
    verify_stream_transfer(ep_a, st_a, "127.0.0.1", 4001, st_a.cli_cid, ep_b, st_b, "127.0.0.1", 4002, st_b.srv_cid, 2, "uni-cli-2", now_ns);
    verify_stream_transfer(ep_b, st_b, "127.0.0.1", 4002, st_b.srv_cid, ep_a, st_a, "127.0.0.1", 4001, st_a.cli_cid, 3, "uni-srv-3", now_ns);
}

fn test_deferred_rpk_timeout_and_close() {
    let seed_c: u8[32] = [0x33; 32];
    let seed_s: u8[32] = [0x44; 32];
    var spki_c: u8[44] = [0; 44];
    var spki_s: u8[44] = [0; 44];
    make_ed25519_spki(seed_c, spki_c);
    make_ed25519_spki(seed_s, spki_s);

    var cfg_s = quic::QuicEndpointConfig {
        accept_incoming: true,
        max_conns:       4,
        idle_timeout_ms: 5000,
        ..
    };
    assert(cfg_s.alpn_wire.try_set(ALPN_IROH_P2P));
    let cfg_c = make_rpk_ep_config(seed_c, spki_c);
    var ep_s, ok_s = quic::quic_endpoint_open(cfg_s);
    var ep_c, ok_c = quic::quic_endpoint_open(cfg_c);
    assert(ok_s && ok_c);
    defer quic::quic_endpoint_close(ep_s);
    defer quic::quic_endpoint_close(ep_c);

    assert(!quic::quic_endpoint_set_credentials_pem(ep_s, 99999, "", ""));

    var now_ns: u64 = 2000000000;
    let tls_cs = make_rpk_tls_cfg(seed_c, spki_c, spki_s);
    let cli_cid, ok_d = quic::quic_endpoint_dial(ep_c, "127.0.0.1", 5002, ALPN_IROH_P2P, tls_cs, now_ns);
    assert(ok_d && cli_cid > 0);

    var st_c = EpTestStats { .. };
    var st_s = EpTestStats { .. };
    pump_sansio_pair(ep_c, st_c, "127.0.0.1", 5001, ep_s, st_s, "127.0.0.1", 5002, now_ns, 8);
    assert(st_s.need_cred == 1);

    assert(quic::quic_endpoint_set_credentials_rpk(
        ep_s, st_s.need_cred_cid, spki_s[..], seed_s, tls::QuicClientAuthMode.RequireRawPublicKey,
    ));
    pump_sansio_pair(ep_c, st_c, "127.0.0.1", 5001, ep_s, st_s, "127.0.0.1", 5002, now_ns);
    assert(st_c.cli_hs && st_s.srv_hs);

    let dl = quic::quic_endpoint_next_timeout_ns(ep_c);
    assert(dl > now_ns);
    quic::quic_endpoint_on_timeout(ep_c, now_ns + 1000000);
    quic::quic_endpoint_close_conn(ep_c, cli_cid, 0, "done");
    pump_sansio_pair(ep_c, st_c, "127.0.0.1", 5001, ep_s, st_s, "127.0.0.1", 5002, now_ns);
    assert(st_c.closed >= 1 && st_s.closed >= 1);
    let drain_dl = quic::quic_endpoint_next_timeout_ns(ep_c);
    if drain_dl > 0 {
        quic::quic_endpoint_on_timeout(ep_c, drain_dl);
        assert(quic::quic_endpoint_next_timeout_ns(ep_c) == 0);
    }
}

fn test_retry_flow() {
    let seed_c: u8[32] = [0x55; 32];
    let seed_s: u8[32] = [0x66; 32];
    var spki_c: u8[44] = [0; 44];
    var spki_s: u8[44] = [0; 44];
    make_ed25519_spki(seed_c, spki_c);
    make_ed25519_spki(seed_s, spki_s);

    let cfg_c = make_rpk_ep_config(seed_c, spki_c);
    var cfg_s = make_rpk_ep_config(seed_s, spki_s);
    cfg_s.enable_retry = true;
    var ep_c, ok_c = quic::quic_endpoint_open(cfg_c);
    var ep_s, ok_s = quic::quic_endpoint_open(cfg_s);
    assert(ok_c && ok_s);
    defer quic::quic_endpoint_close(ep_c);
    defer quic::quic_endpoint_close(ep_s);

    var now_ns: u64 = 3000000000;
    let tls_cs = make_rpk_tls_cfg(seed_c, spki_c, spki_s);
    let cid_c, ok_d = quic::quic_endpoint_dial(ep_c, "127.0.0.1", 6002, ALPN_IROH_P2P, tls_cs, now_ns);
    assert(ok_d && cid_c > 0);

    var pkt:      u8[..1500] = [];
    var dst_ip:   u8[..64]   = [];
    var dst_port: u16        = 0;
    assert(quic::quic_endpoint_poll_transmit(ep_c, now_ns, pkt, dst_ip, dst_port));
    assert(quic::quic_endpoint_feed_datagram(ep_s, pkt[..], "127.0.0.1", 6001, now_ns));

    var retry_pkt: u8[..1500] = [];
    assert(quic::quic_endpoint_poll_transmit(ep_s, now_ns, retry_pkt, dst_ip, dst_port));
    assert((retry_pkt[0] & 0xF0) == 0xF0);

    var bad_retry: u8[..1500] = [];
    assert(bad_retry.try_set(retry_pkt[..]));
    let last_i = bad_retry.len - 1;
    bad_retry[last_i] = bad_retry[last_i] ^ 0xFF;
    assert(!quic::quic_endpoint_feed_datagram(ep_c, bad_retry[..], "127.0.0.1", 6002, now_ns));
    assert(quic::quic_endpoint_feed_datagram(ep_c, retry_pkt[..], "127.0.0.1", 6002, now_ns));

    var init2: u8[..1500] = [];
    assert(quic::quic_endpoint_poll_transmit(ep_c, now_ns, init2, dst_ip, dst_port));
    assert(init2.len >= 1200);
    assert(quic::quic_endpoint_feed_datagram(ep_s, init2[..], "127.0.0.1", 6001, now_ns));

    var st_c = EpTestStats { .. };
    var st_s = EpTestStats { .. };
    pump_sansio_pair(ep_c, st_c, "127.0.0.1", 6001, ep_s, st_s, "127.0.0.1", 6002, now_ns);
    assert(st_c.cli_hs && st_s.srv_hs);
    verify_peer_identity_and_alpn(ep_c, st_c.cli_cid, spki_s);
    verify_peer_identity_and_alpn(ep_s, st_s.srv_cid, spki_c);
}

fn test_bad_certificate_alert() {
    let seed_c:     u8[32] = [0x71; 32];
    let seed_s:     u8[32] = [0x72; 32];
    let seed_wrong: u8[32] = [0x73; 32];
    var spki_c:     u8[44] = [0; 44];
    var spki_s:     u8[44] = [0; 44];
    var spki_wrong: u8[44] = [0; 44];
    make_ed25519_spki(seed_c, spki_c);
    make_ed25519_spki(seed_s, spki_s);
    make_ed25519_spki(seed_wrong, spki_wrong);

    let cfg_c = make_rpk_ep_config(seed_c, spki_c);
    let cfg_s = make_rpk_ep_config(seed_s, spki_s);
    var ep_c, ok_c = quic::quic_endpoint_open(cfg_c);
    var ep_s, ok_s = quic::quic_endpoint_open(cfg_s);
    assert(ok_c && ok_s);
    defer quic::quic_endpoint_close(ep_c);
    defer quic::quic_endpoint_close(ep_s);

    var now_ns: u64 = 4000000000;
    let tls_cs = make_rpk_tls_cfg(seed_c, spki_c, spki_wrong);
    let _, ok_d = quic::quic_endpoint_dial(ep_c, "127.0.0.1", 7002, ALPN_IROH_P2P, tls_cs, now_ns);
    assert(ok_d);

    var st_c = EpTestStats { .. };
    var st_s = EpTestStats { .. };
    pump_sansio_pair(ep_c, st_c, "127.0.0.1", 7001, ep_s, st_s, "127.0.0.1", 7002, now_ns);
    assert(!st_c.cli_hs && st_c.cli_closed && st_c.cli_has_alert);
    assert(st_c.cli_alert == tls::Alert.BadCertificate && st_c.cli_err == 0x012A);
}

fn test_alpn_mismatch_alert() {
    let seed_c: u8[32] = [0x81; 32];
    let seed_s: u8[32] = [0x82; 32];
    var spki_c: u8[44] = [0; 44];
    var spki_s: u8[44] = [0; 44];
    make_ed25519_spki(seed_c, spki_c);
    make_ed25519_spki(seed_s, spki_s);

    let cfg_c = make_rpk_ep_config(seed_c, spki_c);
    let cfg_s = make_rpk_ep_config(seed_s, spki_s);
    var ep_c, ok_c = quic::quic_endpoint_open(cfg_c);
    var ep_s, ok_s = quic::quic_endpoint_open(cfg_s);
    assert(ok_c && ok_s);
    defer quic::quic_endpoint_close(ep_c);
    defer quic::quic_endpoint_close(ep_s);

    var now_ns: u64 = 5000000000;
    let tls_cs = make_rpk_tls_cfg(seed_c, spki_c, spki_s);
    let _, ok_d = quic::quic_endpoint_dial(ep_c, "127.0.0.1", 8002, "\x08other/p2", tls_cs, now_ns);
    assert(ok_d);

    var st_c = EpTestStats { .. };
    var st_s = EpTestStats { .. };
    pump_sansio_pair(ep_c, st_c, "127.0.0.1", 8001, ep_s, st_s, "127.0.0.1", 8002, now_ns);
    assert(!st_s.srv_hs && st_s.srv_closed && st_s.srv_has_alert);
    assert(st_s.srv_alert == tls::Alert.NoApplicationProtocol && st_s.srv_err == 0x0178);
    assert(st_c.cli_closed && st_c.cli_has_alert);
    assert(st_c.cli_alert == tls::Alert.NoApplicationProtocol && st_c.cli_err == 0x0178);
}

fn test_deferred_rpk_alert_and_handshake_close() {
    let seed_c: u8[32] = [0x91; 32];
    let seed_s: u8[32] = [0x92; 32];
    let seed_x: u8[32] = [0x93; 32];
    var spki_c: u8[44] = [0; 44];
    var spki_s: u8[44] = [0; 44];
    var spki_x: u8[44] = [0; 44];
    make_ed25519_spki(seed_c, spki_c);
    make_ed25519_spki(seed_s, spki_s);
    make_ed25519_spki(seed_x, spki_x);

    // 1. Deferred RPK rejection surfaces NoApplicationProtocol + closes slot cleanly
    var cfg_def = quic::QuicEndpointConfig { accept_incoming: true, max_conns: 4, .. };
    assert(cfg_def.alpn_wire.try_set(ALPN_IROH_P2P));
    let cfg_c = make_rpk_ep_config(seed_c, spki_c);
    var ep_c, ok_c = quic::quic_endpoint_open(cfg_c);
    var ep_s, ok_s = quic::quic_endpoint_open(cfg_def);
    assert(ok_c && ok_s);
    defer quic::quic_endpoint_close(ep_c);
    defer quic::quic_endpoint_close(ep_s);

    var now_ns: u64 = 6000000000;
    var tls_no_cli_rpk = make_rpk_tls_cfg(seed_c, spki_c, spki_s);
    tls_no_cli_rpk.client_cert_type = tls::CertificateType.X509;
    let _, ok_d1 = quic::quic_endpoint_dial(ep_c, "127.0.0.1", 8102, ALPN_IROH_P2P, tls_no_cli_rpk, now_ns);
    assert(ok_d1);

    var st_c = EpTestStats { .. };
    var st_s = EpTestStats { .. };
    pump_sansio_pair(ep_c, st_c, "127.0.0.1", 8101, ep_s, st_s, "127.0.0.1", 8102, now_ns, 8);
    assert(st_s.need_cred == 1);
    let _ = quic::quic_endpoint_set_credentials_rpk(
        ep_s, st_s.need_cred_cid, spki_s[..], seed_s, tls::QuicClientAuthMode.RequireRawPublicKey,
    );
    pump_sansio_pair(ep_c, st_c, "127.0.0.1", 8101, ep_s, st_s, "127.0.0.1", 8102, now_ns);
    assert(st_s.srv_closed && st_s.srv_has_alert && st_s.srv_alert == tls::Alert.UnsupportedCertificate);
    assert(st_c.cli_closed && st_c.cli_err == 0x012B);

    // 2. Server pre-confirmation client CertificateVerify rejection uses Handshake close, not 1-RTT
    let tls_bad_cv = make_rpk_tls_cfg(seed_c, spki_x, spki_s);
    let _, ok_d2 = quic::quic_endpoint_dial(ep_c, "127.0.0.1", 8202, ALPN_IROH_P2P, tls_bad_cv, now_ns);
    assert(ok_d2);
    let cfg_s2 = make_rpk_ep_config(seed_s, spki_s);
    var ep_s2, ok_s2 = quic::quic_endpoint_open(cfg_s2);
    assert(ok_s2);
    defer quic::quic_endpoint_close(ep_s2);
    var st_c2 = EpTestStats { .. };
    var st_s2 = EpTestStats { .. };
    pump_sansio_pair(ep_c, st_c2, "127.0.0.1", 8201, ep_s2, st_s2, "127.0.0.1", 8202, now_ns);
    assert(!st_s2.srv_hs && st_s2.srv_closed && st_s2.srv_err == 0x0133);
    assert(st_c2.cli_closed && st_c2.cli_has_alert);
    assert(st_c2.cli_alert == tls::Alert.DecryptError && st_c2.cli_err == 0x0133);
}

fn test_stateless_reset_and_dcid_bounds() {
    let seed_c: u8[32] = [0xA1; 32];
    let seed_s: u8[32] = [0xA2; 32];
    var spki_c: u8[44] = [0; 44];
    var spki_s: u8[44] = [0; 44];
    make_ed25519_spki(seed_c, spki_c);
    make_ed25519_spki(seed_s, spki_s);

    let cfg_c = make_rpk_ep_config(seed_c, spki_c);
    var ep_c, ok_c = quic::quic_endpoint_open(cfg_c);
    let cfg_s = make_rpk_ep_config(seed_s, spki_s);
    var ep_s, ok_s = quic::quic_endpoint_open(cfg_s);
    assert(ok_c && ok_s);
    defer quic::quic_endpoint_close(ep_c);
    defer quic::quic_endpoint_close(ep_s);

    var now_ns: u64 = 7000000000;
    let tls_cs = make_rpk_tls_cfg(seed_c, spki_c, spki_s);
    let cli_cid, ok_d = quic::quic_endpoint_dial(ep_c, "127.0.0.1", 8302, ALPN_IROH_P2P, tls_cs, now_ns);
    assert(ok_d && cli_cid > 0);

    var st_c = EpTestStats { .. };
    var st_s = EpTestStats { .. };
    pump_sansio_pair(ep_c, st_c, "127.0.0.1", 8301, ep_s, st_s, "127.0.0.1", 8302, now_ns);
    assert(st_c.cli_hs && st_s.srv_hs);

    // Undersized (< 8B) Initial DCID must be rejected per RFC 9000 Section 7.2
    var short_dcid_init: u8[1200] = [0; 1200];
    short_dcid_init[0] = 0xC0;
    short_dcid_init[4] = 0x01;
    short_dcid_init[5] = 4;
    assert(!quic::quic_endpoint_feed_datagram(ep_s, short_dcid_init[..], "127.0.0.1", 8399, now_ns));

    // Oversized peer_ip (> 64B) on max_conns=1 must not underflow active_conns
    var cfg_lim = make_rpk_ep_config(seed_c, spki_c);
    cfg_lim.max_conns = 1;
    var ep_lim, ok_l = quic::quic_endpoint_open(cfg_lim);
    assert(ok_l);
    defer quic::quic_endpoint_close(ep_lim);
    let c_lim1, ok_l1 = quic::quic_endpoint_dial(ep_lim, "127.0.0.1", 8402, ALPN_IROH_P2P, tls_cs, now_ns);
    assert(ok_l1 && c_lim1 > 0);
    let bad_ip65: const u8[:] = "127.0.0.1_padding_0123456789abcdef0123456789abcdef0123456789abcdefX";
    let _, ok_bad_ip = quic::quic_endpoint_dial(ep_lim, bad_ip65, 8402, ALPN_IROH_P2P, tls_cs, now_ns);
    assert(!ok_bad_ip);

    // Inbound matching peer Stateless Reset closes connection cleanly without bouncing reset
    let raw_tp = quic::quic_endpoint_peer_tp(ep_c, cli_cid);
    let tp, ok_tp = quic::decode_transport_params(raw_tp[..], true);
    assert(ok_tp && tp.has_stateless_reset_token);
    var sr_pkt: u8[..64] = [];
    assert(sr_pkt.try_push(0x41));
    for _ in 26 { assert(sr_pkt.try_push(0xAB)); }
    assert(sr_pkt.try_append(tp.stateless_reset_token[..]));
    assert(quic::quic_endpoint_feed_datagram(ep_c, sr_pkt[..], "127.0.0.1", 8302, now_ns));
    drain_ep_events(ep_c, st_c);
    assert(st_c.cli_closed);
    var out_pkt: u8[..1500] = [];
    var out_ip:  u8[..64]   = [];
    var out_p:   u16        = 0;
    assert(!quic::quic_endpoint_poll_transmit(ep_c, now_ns, out_pkt, out_ip, out_p));
}

fn test_stream_reset_and_stop_sending() {
    let seed_c: u8[32] = [0xB1; 32];
    let seed_s: u8[32] = [0xB2; 32];
    var spki_c: u8[44] = [0; 44];
    var spki_s: u8[44] = [0; 44];
    make_ed25519_spki(seed_c, spki_c);
    make_ed25519_spki(seed_s, spki_s);

    let cfg_c = make_rpk_ep_config(seed_c, spki_c);
    let cfg_s = make_rpk_ep_config(seed_s, spki_s);
    var ep_c, ok_c = quic::quic_endpoint_open(cfg_c);
    var ep_s, ok_s = quic::quic_endpoint_open(cfg_s);
    assert(ok_c && ok_s);
    defer quic::quic_endpoint_close(ep_c);
    defer quic::quic_endpoint_close(ep_s);

    var now_ns: u64 = 8000000000;
    let tls_cs = make_rpk_tls_cfg(seed_c, spki_c, spki_s);
    let cid_c, ok_d = quic::quic_endpoint_dial(ep_c, "127.0.0.1", 9102, ALPN_IROH_P2P, tls_cs, now_ns);
    assert(ok_d && cid_c > 0);

    var st_c = EpTestStats { .. };
    var st_s = EpTestStats { .. };
    pump_sansio_pair(ep_c, st_c, "127.0.0.1", 9101, ep_s, st_s, "127.0.0.1", 9102, now_ns);
    assert(st_c.cli_hs && st_s.srv_hs);

    // Validation bounds: unknown conn_id, > QUIC_VARINT_MAX error, wrong uni direction.
    assert(!quic::quic_endpoint_stream_reset(ep_c, 99999, 0, 1));
    assert(!quic::quic_endpoint_stream_stop_sending(ep_c, 99999, 0, 1));
    let cli_u, ok_cu = quic::quic_endpoint_open_uni_stream(ep_c, st_c.cli_cid);
    assert(ok_cu);
    assert(!quic::quic_endpoint_stream_reset(ep_c, st_c.cli_cid, cli_u, 0x4000000000000000));
    assert(!quic::quic_endpoint_stream_stop_sending(ep_c, st_c.cli_cid, cli_u, 1));

    let sid_r, ok_r = quic::quic_endpoint_open_bidi_stream(ep_c, st_c.cli_cid);
    assert(ok_r);
    let wr_r, ok_wr = quic::quic_endpoint_stream_write(ep_c, st_c.cli_cid, sid_r, "req-bad", false);
    assert(ok_wr && wr_r == 7);
    pump_sansio_pair(ep_c, st_c, "127.0.0.1", 9101, ep_s, st_s, "127.0.0.1", 9102, now_ns);
    assert(st_s.rx_stream == sid_r && core::ct_eq_bytes(st_s.rx_buf[..], "req-bad"));

    // Server sends RESET_STREAM(4) -> client emits StreamReset(err=4) without closing connection.
    assert(quic::quic_endpoint_stream_reset(ep_s, st_s.srv_cid, sid_r, 4));
    pump_sansio_pair(ep_c, st_c, "127.0.0.1", 9101, ep_s, st_s, "127.0.0.1", 9102, now_ns);
    assert(st_c.reset_count == 1 && st_c.reset_stream == sid_r && st_c.reset_err == 4);
    assert(!st_c.cli_closed && !st_s.srv_closed);

    // Server sends STOP_SENDING(7) on active bidi stream -> client receives StreamReset(err=7) and sends RESET_STREAM(7).
    let sid_s, ok_ss = quic::quic_endpoint_open_bidi_stream(ep_c, st_c.cli_cid);
    assert(ok_ss);
    let wr_s, ok_wrs = quic::quic_endpoint_stream_write(ep_c, st_c.cli_cid, sid_s, "stop-me", false);
    assert(ok_wrs && wr_s == 7);
    pump_sansio_pair(ep_c, st_c, "127.0.0.1", 9101, ep_s, st_s, "127.0.0.1", 9102, now_ns);
    assert(quic::quic_endpoint_stream_stop_sending(ep_s, st_s.srv_cid, sid_s, 7));
    pump_sansio_pair(ep_c, st_c, "127.0.0.1", 9101, ep_s, st_s, "127.0.0.1", 9102, now_ns);
    assert(st_c.reset_count == 2 && st_c.reset_stream == sid_s && st_c.reset_err == 7);
    assert(st_s.reset_count == 1 && st_s.reset_stream == sid_s && st_s.reset_err == 7);
    assert(!st_c.cli_closed && !st_s.srv_closed);

    // Connection remains healthy for subsequent streams.
    let sid_ok, ok_ok = quic::quic_endpoint_open_bidi_stream(ep_c, st_c.cli_cid);
    assert(ok_ok);
    verify_stream_transfer(ep_c, st_c, "127.0.0.1", 9101, st_c.cli_cid, ep_s, st_s, "127.0.0.1", 9102, st_s.srv_cid, sid_ok, "after-ctrl", now_ns);

    // Buffered unread RX before STOP_SENDING must not fabricate zero bytes on subsequent read or frames.
    let sid_un, ok_un = quic::quic_endpoint_open_bidi_stream(ep_c, st_c.cli_cid);
    assert(ok_un);
    let wr_un, ok_wun = quic::quic_endpoint_stream_write(ep_c, st_c.cli_cid, sid_un, "unread-buf", false);
    assert(ok_wun && wr_un == 10);
    // Pump packets into server WITHOUT draining server events so RX stays buffered in slabs.
    var pkt:      u8[..1500] = [];
    var dst_ip:   u8[..64]   = [];
    var dst_port: u16        = 0;
    while quic::quic_endpoint_poll_transmit(ep_c, now_ns, pkt, dst_ip, dst_port) {
        assert(quic::quic_endpoint_feed_datagram(ep_s, pkt[..], "127.0.0.1", 9101, now_ns));
    }
    assert(quic::quic_endpoint_stream_stop_sending(ep_s, st_s.srv_cid, sid_un, 9));
    var junk: u8[>..] = [];
    var junk_fin = false;
    assert(quic::quic_endpoint_stream_read(ep_s, st_s.srv_cid, sid_un, junk, junk_fin) == -1);
    assert(junk.len == 0 && !junk_fin);
    // In-flight STREAM+FIN arriving after STOP_SENDING must be dropped without fabricating 0x00 bytes.
    let wr_un2, ok_wun2 = quic::quic_endpoint_stream_write(ep_c, st_c.cli_cid, sid_un, "late-tail", true);
    assert(ok_wun2 && wr_un2 == 9);
    while quic::quic_endpoint_poll_transmit(ep_c, now_ns, pkt, dst_ip, dst_port) {
        assert(quic::quic_endpoint_feed_datagram(ep_s, pkt[..], "127.0.0.1", 9101, now_ns));
    }
    assert(quic::quic_endpoint_stream_read(ep_s, st_s.srv_cid, sid_un, junk, junk_fin) == -1);
    assert(junk.len == 0);
    pump_sansio_pair(ep_c, st_c, "127.0.0.1", 9101, ep_s, st_s, "127.0.0.1", 9102, now_ns);
    assert(!st_c.cli_closed && !st_s.srv_closed);
}

fn test_stop_sending_flow_control_and_reclaim() {
    let seed_c: u8[32] = [0xC1; 32];
    let seed_s: u8[32] = [0xC2; 32];
    var spki_c: u8[44] = [0; 44];
    var spki_s: u8[44] = [0; 44];
    make_ed25519_spki(seed_c, spki_c);
    make_ed25519_spki(seed_s, spki_s);

    let cfg_c = make_rpk_ep_config(seed_c, spki_c);
    let cfg_s = make_rpk_ep_config(seed_s, spki_s);
    var ep_c, ok_c = quic::quic_endpoint_open(cfg_c);
    var ep_s, ok_s = quic::quic_endpoint_open(cfg_s);
    assert(ok_c && ok_s);
    defer quic::quic_endpoint_close(ep_c);
    defer quic::quic_endpoint_close(ep_s);

    var now_ns: u64 = 9000000000;
    let tls_cs = make_rpk_tls_cfg(seed_c, spki_c, spki_s);
    let cid_c, ok_d = quic::quic_endpoint_dial(ep_c, "127.0.0.1", 9202, ALPN_IROH_P2P, tls_cs, now_ns);
    assert(ok_d && cid_c > 0);

    var st_c = EpTestStats { .. };
    var st_s = EpTestStats { .. };
    pump_sansio_pair(ep_c, st_c, "127.0.0.1", 9201, ep_s, st_s, "127.0.0.1", 9202, now_ns);
    assert(st_c.cli_hs && st_s.srv_hs);

    // Transfer > 65536 bytes across 140 (> 128 stream table) uni streams stopped via STOP_SENDING:
    // exercises both DataRecvd credit release (#486) and post-STOP_SENDING FIN credit release (#487).
    var chunk600: u8[600]    = [0x5A; 600];
    var pkt:      u8[..1500] = [];
    var dst_ip:   u8[..64]   = [];
    var dst_port: u16        = 0;
    var ev = quic::QuicEndpointEvent { .. };
    for i in 140 {
        now_ns += 100000000;
        let u, ok_u = quic::quic_endpoint_open_uni_stream(ep_c, st_c.cli_cid);
        assert(ok_u);
        let send_fin_first = (i % 2) == 0;
        let wn, ok_wn = quic::quic_endpoint_stream_write(ep_c, st_c.cli_cid, u, chunk600[..], send_fin_first);
        assert(ok_wn && wn == 600);
        var sent_u: i64 = 0;
        while quic::quic_endpoint_poll_transmit(ep_c, now_ns, pkt, dst_ip, dst_port) {
            assert(quic::quic_endpoint_feed_datagram(ep_s, pkt[..], "127.0.0.1", 9201, now_ns));
            sent_u += 1;
        }
        assert(sent_u > 0);
        while quic::quic_endpoint_poll_event(ep_s, ev) {}
        assert(quic::quic_endpoint_stream_stop_sending(ep_s, st_s.srv_cid, u, 8));
        if !send_fin_first {
            let wn2, ok_wn2 = quic::quic_endpoint_stream_write(ep_c, st_c.cli_cid, u, chunk600[..], true);
            assert(ok_wn2 && wn2 == 600);
            now_ns += 100000000;
            var sent_u2: i64 = 0;
            while quic::quic_endpoint_poll_transmit(ep_c, now_ns, pkt, dst_ip, dst_port) {
                assert(quic::quic_endpoint_feed_datagram(ep_s, pkt[..], "127.0.0.1", 9201, now_ns));
                sent_u2 += 1;
            }
            assert(sent_u2 > 0);
        }
        now_ns += 100000000;
        pump_sansio_pair(ep_c, st_c, "127.0.0.1", 9201, ep_s, st_s, "127.0.0.1", 9202, now_ns);
        now_ns += 100000000;
        pump_sansio_pair(ep_c, st_c, "127.0.0.1", 9201, ep_s, st_s, "127.0.0.1", 9202, now_ns);
    }
    let sid_fin, ok_f = quic::quic_endpoint_open_bidi_stream(ep_c, st_c.cli_cid);
    assert(ok_f);
    verify_stream_transfer(
        ep_c, st_c, "127.0.0.1", 9201, st_c.cli_cid,
        ep_s, st_s, "127.0.0.1", 9202, st_s.srv_cid, sid_fin, "fc-alive", now_ns,
    );
}

fn test_partial_stream_read_into() {
    let seed_a: u8[32] = [0x91; 32];
    let seed_b: u8[32] = [0x92; 32];
    var spki_a: u8[44] = [0; 44];
    var spki_b: u8[44] = [0; 44];
    make_ed25519_spki(seed_a, spki_a);
    make_ed25519_spki(seed_b, spki_b);
    let cfg_a = make_rpk_ep_config(seed_a, spki_a);
    let cfg_b = make_rpk_ep_config(seed_b, spki_b);
    var ep_a, ok_a = quic::quic_endpoint_open(cfg_a);
    var ep_b, ok_b = quic::quic_endpoint_open(cfg_b);
    assert(ok_a && ok_b);
    defer quic::quic_endpoint_close(ep_a);
    defer quic::quic_endpoint_close(ep_b);

    var now_ns: u64 = 9000000000;
    let tls_ab = make_rpk_tls_cfg(seed_a, spki_a, spki_b);
    let tls_ba = make_rpk_tls_cfg(seed_b, spki_b, spki_a);
    var mapped: u8[16] = [0; 16];
    mapped[10] = 0xFF;
    mapped[11] = 0xFF;
    mapped[12] = 127;
    mapped[15] = 1;
    let cid_a_cli, ok_da = quic::quic_endpoint_dial_bin(
        ep_a, mapped[..], 9502, ALPN_IROH_P2P, tls_ab, now_ns,
    );
    let peer_b, ok_peer_b = quic::wire_addr_from_text("127.0.0.1", 9501);
    let cid_b_cli, ok_db = quic::quic_endpoint_dial_addr(
        ep_b, peer_b, ALPN_IROH_P2P, tls_ba, now_ns,
    );
    assert(ok_peer_b && ok_da && ok_db && cid_a_cli > 0 && cid_b_cli > 0);

    var st_a = EpTestStats { .. };
    var st_b = EpTestStats { .. };
    pump_sansio_pair(ep_a, st_a, "127.0.0.1", 9501, ep_b, st_b, "127.0.0.1", 9502, now_ns);
    assert(st_a.cli_hs && st_b.srv_hs);

    let sid, ok_sid = quic::quic_endpoint_open_bidi_stream(ep_a, st_a.cli_cid);
    assert(ok_sid);
    var payload: u8[130] = [0; 130];
    for i in 130 { payload[i] = (i & 0xFF) as u8; }
    let wr, ok_wr = quic::quic_endpoint_stream_write(
        ep_a, st_a.cli_cid, sid, payload[..], true,
    );
    assert(ok_wr && wr == 130);
    st_b.rx_buf.clear();
    st_b.rx_stream = 0;
    st_b.rx_fin = false;
    pump_sansio_pair(ep_a, st_a, "127.0.0.1", 9501, ep_b, st_b, "127.0.0.1", 9502, now_ns);
    assert(st_b.rx_stream == sid && !st_b.rx_fin && st_b.rx_buf.len == 64);
    assert(core::ct_eq_bytes(st_b.rx_buf[..], payload[..64]));

    var acc: u8[130] = [0; 130];
    for i in 64 { acc[i] = st_b.rx_buf[i]; }
    var pos: i64    = 64;
    var tmp: u8[64] = [0; 64];
    var fin = false;
    var zero_out: u8[0] = []; // zero-length slice must not consume or fail
    let n0 = quic::quic_endpoint_stream_read_into(ep_b, st_b.srv_cid, sid, zero_out[..], fin);
    assert(n0 == 0 && !fin);
    let n1 = quic::quic_endpoint_stream_read_into(ep_b, st_b.srv_cid, sid, tmp[..], fin);
    assert(n1 == 64 && !fin);
    for i in 64 { acc[pos + i] = tmp[i]; }
    pos += 64;
    let n2 = quic::quic_endpoint_stream_read_into(ep_b, st_b.srv_cid, sid, tmp[..], fin);
    assert(n2 == 2 && fin);
    for i in 2 { acc[pos + i] = tmp[i]; }
    pos += 2;
    assert(pos == 130 && core::ct_eq_bytes(acc[..], payload[..]));
}

fn main() {
    test_concurrent_mutual_dial_and_parity();
    test_deferred_rpk_timeout_and_close();
    test_retry_flow();
    test_bad_certificate_alert();
    test_alpn_mismatch_alert();
    test_deferred_rpk_alert_and_handshake_close();
    test_stateless_reset_and_dcid_bounds();
    test_stream_reset_and_stop_sending();
    test_stop_sending_flow_control_and_reclaim();
    test_partial_stream_read_into();
    print("CHECK_QUIC_ENDPOINT_OK\n");
}

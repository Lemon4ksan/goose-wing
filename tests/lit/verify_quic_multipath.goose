// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Verification of Multipath QUIC (draft-ietf-quic-multipath-21): TP 0x3e (INITIAL_MAX_PATH_ID),
// 96-bit PPN AEAD nonce, PATH_* wire codecs, endpoint multi-path lifecycle, and security bounds.
// RUN: goose build -O2 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s
// CHECK: CHECK_QUIC_MULTIPATH_OK

import std;
import crypto from "SorinS/goose-crypto@v0.9.8";
import wing from "../..";

namespace core = wing_core;
namespace tls = wing_tls;
namespace quic = wing_quic;
namespace rfc = wing_rfc;

const ALPN_MP_P2P: const u8[:] = "\x06mp/p2p";

fn make_mp_rpk_spki(seed: const u8[32]&, out_spki: u8[44]&) {
    let pfx: u8[12] = [0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00];
    let pk = core::ed25519_public_key(seed);
    for i in 12 { out_spki[i] = pfx[i]; }
    for i in 32 { out_spki[12 + i] = pk[i]; }
}

struct MpStats {
    cli_hs:        bool                 = false,
    srv_hs:        bool                 = false,
    cli_cid:       u64                  = 0,
    srv_cid:       u64                  = 0,
    opened_cnt:    u32                  = 0,
    last_open_pid: u64                  = 0,
    status_cnt:    u32                  = 0,
    last_st_pid:   u64                  = 0,
    last_st:       quic::QuicPathStatus = quic::QuicPathStatus.Available,
    aband_cnt:     u32                  = 0,
    last_ab_pid:   u64                  = 0,
    last_ab_err:   u64                  = 0,
    dgram_cnt:     u32                  = 0,
    last_dg_pid:   u64                  = 0,
    last_dg:       u8[..1500]           = [],
    stream_cnt:    u32                  = 0,
    last_stream:   u64                  = 0,
    closed:        bool                 = false,
    close_err:     u64                  = 0,
}

fn drain_mp_events(ep: quic::QuicEndpoint&, st: MpStats&, is_srv: bool) {
    var ev = quic::QuicEndpointEvent { .. };
    while quic::quic_endpoint_poll_event(ep, ev) {
        if ev.kind == quic::QuicEndpointEventKind.HandshakeComplete {
            if is_srv { st.srv_hs = true; st.srv_cid = ev.conn_id; }
            else { st.cli_hs = true; st.cli_cid = ev.conn_id; }
        } else if ev.kind == quic::QuicEndpointEventKind.PathOpened {
            st.opened_cnt += 1;
            st.last_open_pid = ev.path_id;
        } else if ev.kind == quic::QuicEndpointEventKind.PathStatusChanged {
            st.status_cnt += 1;
            st.last_st_pid = ev.path_id;
            st.last_st = ev.path_status;
        } else if ev.kind == quic::QuicEndpointEventKind.PathAbandoned {
            st.aband_cnt += 1;
            st.last_ab_pid = ev.path_id;
            st.last_ab_err = ev.error_code;
        } else if ev.kind == quic::QuicEndpointEventKind.DatagramReceived {
            st.dgram_cnt += 1;
            st.last_dg_pid = ev.path_id;
            let _ = st.last_dg.try_set(ev.data[..]);
        } else if ev.kind == quic::QuicEndpointEventKind.StreamReadable {
            st.stream_cnt += 1;
            st.last_stream = ev.stream_id;
        } else if ev.kind == quic::QuicEndpointEventKind.ConnectionClosed {
            st.closed = true;
            st.close_err = ev.error_code;
        }
    }
}

fn pump_mp_pair(
    ep_c:   quic::QuicEndpoint&,
    st_c:   MpStats&,
    ep_s:   quic::QuicEndpoint&,
    st_s:   MpStats&,
    now_ns: u64&,
) {
    var pkt:     u8[..1500] = [];
    var tx_ip:   u8[..64]   = [];
    var tx_port: u16        = 0;
    for _ in 50 {
        var moved = false;
        while quic::quic_endpoint_poll_transmit(ep_c, now_ns, pkt, tx_ip, tx_port) {
            moved = true;
            var s_ip = "127.0.0.1";
            var s_port: u16 = 5201;
            if tx_port == 6001 { s_ip = "127.0.0.10"; s_port = 5211; }
            else if tx_port == 6002 { s_ip = "127.0.0.11"; s_port = 5212; }
            let _ = quic::quic_endpoint_feed_datagram(ep_s, pkt[..], s_ip, s_port, now_ns);
        }
        while quic::quic_endpoint_poll_transmit(ep_s, now_ns, pkt, tx_ip, tx_port) {
            moved = true;
            var c_ip = "127.0.0.2";
            var c_port: u16 = 5202;
            if tx_port == 5211 { c_ip = "127.0.0.10"; c_port = 6001; }
            else if tx_port == 5212 { c_ip = "127.0.0.11"; c_port = 6002; }
            let _ = quic::quic_endpoint_feed_datagram(ep_c, pkt[..], c_ip, c_port, now_ns);
        }
        drain_mp_events(ep_c, st_c, false);
        drain_mp_events(ep_s, st_s, true);
        now_ns += 5000000;
        if !moved { break; }
    }
}

fn test_multipath_tp_nonce_and_codecs() {
    var tp = quic::QuicTransportParams {
        original_destination_connection_id: [0x11, 0x22, 0x33, 0x44],
        initial_source_connection_id:       [0x55, 0x66, 0x77, 0x88],
        has_initial_max_path_id:            true,
        initial_max_path_id:                4,
        ..
    };
    var enc: u8[..256] = [];
    assert(quic::encode_transport_params(tp, true, enc));
    let dec, ok_tp = quic::decode_transport_params(enc[..], true);
    assert(ok_tp && dec.has_initial_max_path_id && dec.initial_max_path_id == 4);

    var bad_tp = tp;
    bad_tp.initial_max_path_id = rfc::QUIC_MAX_PATH_ID + 1;
    var bad_enc: u8[..256] = [];
    assert(!quic::encode_transport_params(bad_tp, true, bad_enc));

    let iv: u8[12] = [0x10, 0x20, 0x30, 0x40, 0, 0, 0, 0, 0, 0, 0, 0x05];
    let n0, ok0 = quic::compute_multipath_nonce(iv, 0, 0x0A);
    assert(ok0 && n0[0] == 0x10 && n0[3] == 0x40 && n0[11] == (0x05 ^ 0x0A));
    let n1, ok1 = quic::compute_multipath_nonce(iv, 0x01020304, 0x01);
    assert(ok1 && n1[0] == (0x10 ^ 0x01) && n1[1] == (0x20 ^ 0x02) && n1[2] == (0x30 ^ 0x03) && n1[3] == (0x40 ^ 0x04));
    assert(n1[11] == (0x05 ^ 0x01));
    let _, ok_bad_n = quic::compute_multipath_nonce(iv, rfc::QUIC_MAX_PATH_ID + 1, 0);
    assert(!ok_bad_n);

    var wire: u8[..256] = [];
    var ack = quic::AckFrame { largest_acked: 5, ack_delay: 1, first_ack_range: 2, .. };
    let tok: u8[16] = [0xAA; 16];
    assert(quic::encode_path_ack_frame(2, ack, wire));
    assert(quic::encode_path_abandon_frame(2, rfc::QUIC_MP_ERR_PATH_UNSTABLE_OR_POOR, wire));
    assert(quic::encode_path_status_frame(1, quic::QuicPathStatus.Backup, 3, wire));
    assert(quic::encode_path_status_frame(1, quic::QuicPathStatus.Available, 4, wire));
    let cid_p1: u8[4] = [0xA1, 0xB2, 0xC3, 0xD4];
    assert(quic::encode_path_new_conn_id_frame(1, 2, 1, cid_p1[..], tok, wire));
    assert(quic::encode_path_retire_conn_id_frame(1, 0, wire));
    assert(quic::encode_max_path_id_frame(8, wire));
    assert(quic::encode_paths_blocked_frame(3, wire));
    assert(quic::encode_path_cids_blocked_frame(1, 5, wire));

    var idx: i64 = 0;
    let fa, oka = quic::decode_frame_cursor(wire[..], idx);
    assert(oka && fa.frame_type == quic::QuicFrameType.PathAck && fa.path_id == 2);
    let fb, okb = quic::decode_frame_cursor(wire[..], idx);
    assert(okb && fb.frame_type == quic::QuicFrameType.PathAbandon && fb.error_code == rfc::QUIC_MP_ERR_PATH_UNSTABLE_OR_POOR);
    let fc, okc = quic::decode_frame_cursor(wire[..], idx);
    assert(okc && fc.frame_type == quic::QuicFrameType.PathStatusBackup && fc.offset == 3);
    let fd, okd = quic::decode_frame_cursor(wire[..], idx);
    assert(okd && fd.frame_type == quic::QuicFrameType.PathStatusAvailable && fd.offset == 4);
    let fe, oke = quic::decode_frame_cursor(wire[..], idx);
    assert(oke && fe.frame_type == quic::QuicFrameType.PathNewConnectionId && fe.path_id == 1);
    let ff, okf = quic::decode_frame_cursor(wire[..], idx);
    assert(okf && ff.frame_type == quic::QuicFrameType.PathRetireConnectionId && ff.path_id == 1);
    let fg, okg = quic::decode_frame_cursor(wire[..], idx);
    assert(okg && fg.frame_type == quic::QuicFrameType.MaxPathId && fg.path_id == 8);
    let fh, okh = quic::decode_frame_cursor(wire[..], idx);
    assert(okh && fh.frame_type == quic::QuicFrameType.PathsBlocked && fh.path_id == 3);
    let fi, oki = quic::decode_frame_cursor(wire[..], idx);
    assert(oki && fi.frame_type == quic::QuicFrameType.PathCidsBlocked && fi.path_id == 1 && fi.offset == 5);
    assert(idx == wire.len);

    var bad_i: i64 = 0;
    let _, ok_trunc = quic::decode_frame_cursor(wire[..wire.len - 1], bad_i);
    let _ = ok_trunc;
    var single: u8[..32] = [];
    assert(quic::encode_path_abandon_frame(1, 0, single));
    var trunc_i: i64 = 0;
    let _, ok_bad = quic::decode_frame_cursor(single[..single.len - 1], trunc_i);
    assert(!ok_bad && trunc_i == 0);
}

fn setup_mp_rpk_endpoints(
    seed_c:      const u8[32]&,
    seed_s:      const u8[32]&,
    cli_max_pid: u64,
    srv_max_pid: u64,
    out_ep_c:    quic::QuicEndpoint&,
    out_ep_s:    quic::QuicEndpoint&,
    out_tls_cli: tls::ClientHandshakeConfig&,
) {
    var spki_c: u8[44] = [0; 44];
    var spki_s: u8[44] = [0; 44];
    make_mp_rpk_spki(seed_c, spki_c);
    make_mp_rpk_spki(seed_s, spki_s);

    var cfg_c = quic::QuicEndpointConfig {
        accept_incoming:         false,
        max_conns:               4,
        idle_timeout_ms:         5000,
        max_datagram_frame_size: 1200,
        enable_multipath:        true,
        initial_max_path_id:     cli_max_pid,
        ..
    };
    var cfg_s = quic::QuicEndpointConfig {
        accept_incoming:         true,
        max_conns:               4,
        idle_timeout_ms:         5000,
        max_datagram_frame_size: 1200,
        enable_multipath:        true,
        initial_max_path_id:     srv_max_pid,
        default_creds: quic::QuicEndpointCreds {
            kind:        quic::QuicEndpointCredsKind.Rpk,
            priv_seed:   seed_s,
            client_auth: tls::QuicClientAuthMode.RequireRawPublicKey,
            ..
        },
        ..
    };
    assert(cfg_s.alpn_wire.try_set(ALPN_MP_P2P) && cfg_s.default_creds.spki_der.try_set(spki_s[..]));
    var ok_c = false;
    var ok_s = false;
    out_ep_c, ok_c = quic::quic_endpoint_open(cfg_c);
    out_ep_s, ok_s = quic::quic_endpoint_open(cfg_s);
    assert(ok_c && ok_s);

    out_tls_cli = tls::ClientHandshakeConfig {
        sni_mode:         tls::TlsSniMode.Omit,
        server_cert_type: tls::CertificateType.RawPublicKey,
        client_cert_type: tls::CertificateType.RawPublicKey,
        verify_mode:      tls::QuicClientVerifyMode.VerifyRawPublicKeyMatch,
        client_priv_seed: seed_c,
        ..
    };
    assert(out_tls_cli.client_cert_der.try_set(spki_c[..]) && out_tls_cli.expected_peer_spki.try_set(spki_s[..]));
}

fn test_live_multipath_lifecycle_and_failover() {
    let seed_c: u8[32] = [0x12; 32];
    let seed_s: u8[32] = [0x34; 32];
    var ep_c = quic::QuicEndpoint { .. };
    var ep_s = quic::QuicEndpoint { .. };
    var tls_cli = tls::ClientHandshakeConfig { .. };
    setup_mp_rpk_endpoints(seed_c, seed_s, 3, 1, ep_c, ep_s, tls_cli);
    defer quic::quic_endpoint_close(ep_c);
    defer quic::quic_endpoint_close(ep_s);

    var now_ns: u64 = 1000000000;
    let cid_c, ok_d = quic::quic_endpoint_dial(ep_c, "127.0.0.2", 5202, ALPN_MP_P2P, tls_cli, now_ns);
    assert(ok_d && cid_c > 0);
    var st_c = MpStats { .. };
    var st_s = MpStats { .. };
    pump_mp_pair(ep_c, st_c, ep_s, st_s, now_ns);
    assert(st_c.cli_hs && st_s.srv_hs);

    // Open path 1 (server initial_max_path_id = 1); path 2 is blocked until MAX_PATH_ID increases.
    let pid1, ok_p1 = quic::quic_endpoint_open_path(ep_c, cid_c, "127.0.0.10", 6001);
    assert(ok_p1 && pid1 == 1);
    let _, ok_p2_blk = quic::quic_endpoint_open_path(ep_c, cid_c, "127.0.0.11", 6002);
    assert(!ok_p2_blk);
    pump_mp_pair(ep_c, st_c, ep_s, st_s, now_ns);
    assert(st_c.opened_cnt == 1 && st_c.last_open_pid == 1 && st_s.opened_cnt == 1 && st_s.last_open_pid == 1);

    var p1_info = quic::QuicPathInfo { .. };
    assert(quic::quic_endpoint_get_path_info(ep_c, cid_c, 1, p1_info));
    assert(p1_info.active && p1_info.validated && !p1_info.abandoned && p1_info.bytes_tx > 0 && p1_info.bytes_rx > 0);

    // PATH_STATUS_BACKUP on path 0 shifts unassigned datagrams to Available path 1.
    assert(quic::quic_endpoint_set_path_status(ep_c, cid_c, 0, quic::QuicPathStatus.Backup));
    pump_mp_pair(ep_c, st_c, ep_s, st_s, now_ns);
    assert(st_s.status_cnt >= 1 && st_s.last_st_pid == 0 && st_s.last_st == quic::QuicPathStatus.Backup);

    assert(quic::quic_endpoint_send_datagram(ep_c, cid_c, "via-path-1"));
    pump_mp_pair(ep_c, st_c, ep_s, st_s, now_ns);
    assert(st_s.dgram_cnt == 1 && st_s.last_dg_pid == 1 && core::ct_eq_bytes(st_s.last_dg[..], "via-path-1"));

    assert(quic::quic_endpoint_set_path_status(ep_c, cid_c, 0, quic::QuicPathStatus.Available));
    pump_mp_pair(ep_c, st_c, ep_s, st_s, now_ns);
    assert(st_s.last_st == quic::QuicPathStatus.Available);

    // Server advertises MAX_PATH_ID = 3 and client opens path 2 cleanly.
    assert(quic::quic_endpoint_set_max_path_id(ep_s, st_s.srv_cid, 3));
    pump_mp_pair(ep_c, st_c, ep_s, st_s, now_ns);
    let pid2, ok_p2 = quic::quic_endpoint_open_path(ep_c, cid_c, "127.0.0.11", 6002);
    assert(ok_p2 && pid2 == 2);
    pump_mp_pair(ep_c, st_c, ep_s, st_s, now_ns);
    assert(st_c.opened_cnt == 2 && st_c.last_open_pid == 2);

    // Abandon path 0 and verify bidirectional stream + datagram failover onto path 1.
    assert(quic::quic_endpoint_abandon_path(ep_c, cid_c, 0, rfc::QUIC_MP_ERR_PATH_UNSTABLE_OR_POOR));
    pump_mp_pair(ep_c, st_c, ep_s, st_s, now_ns);
    assert(st_s.aband_cnt >= 1 && st_s.last_ab_pid == 0 && st_s.last_ab_err == rfc::QUIC_MP_ERR_PATH_UNSTABLE_OR_POOR);
    assert(!quic::quic_endpoint_send_datagram(ep_c, cid_c, "dead-p0", 0));

    let sid, ok_st = quic::quic_endpoint_open_bidi_stream(ep_c, cid_c);
    assert(ok_st);
    let n_wr, ok_wr = quic::quic_endpoint_stream_write(ep_c, cid_c, sid, "failover-stream", true);
    assert(ok_wr && n_wr == 15);
    assert(quic::quic_endpoint_send_datagram(ep_c, cid_c, "failover-dgram", 1));
    pump_mp_pair(ep_c, st_c, ep_s, st_s, now_ns);
    assert(st_s.stream_cnt >= 1 && st_s.last_dg_pid == 1 && core::ct_eq_bytes(st_s.last_dg[..], "failover-dgram"));

    var sbuf: u8[>..] = [];
    var sfin = false;
    let n_rd = quic::quic_endpoint_stream_read(ep_s, st_s.srv_cid, sid, sbuf, sfin);
    assert(n_rd == 15 && sfin && core::ct_eq_bytes(sbuf[..], "failover-stream"));

    // Abandon remaining paths and verify no-open-path grace timeout closes connection cleanly.
    assert(quic::quic_endpoint_abandon_path(ep_c, cid_c, 1, rfc::QUIC_MP_ERR_APPLICATION_ABANDON_PATH));
    assert(quic::quic_endpoint_abandon_path(ep_c, cid_c, 2, rfc::QUIC_MP_ERR_APPLICATION_ABANDON_PATH));
    pump_mp_pair(ep_c, st_c, ep_s, st_s, now_ns);
    quic::quic_endpoint_on_timeout(ep_c, now_ns);
    let dl = quic::quic_endpoint_next_timeout_ns(ep_c);
    assert(dl > 0);
    quic::quic_endpoint_on_timeout(ep_c, dl + 1);
    drain_mp_events(ep_c, st_c, false);
    assert(st_c.closed && st_c.close_err == rfc::QUIC_ERR_NO_ERROR);
}

fn test_multipath_security_bounds() {
    // 1. Unnegotiated multipath frame rejected with PROTOCOL_VIOLATION.
    var conn = quic::new_server_connection([0x11; 8]);
    conn.state = quic::QuicConnState.Established;
    var f_ab: u8[..32] = [];
    assert(quic::encode_path_abandon_frame(1, 0, f_ab));
    let r1 = quic::process_payload(conn, f_ab[..], quic::QuicHeaderType.OneRtt, 1000);
    assert(!r1.handled && conn.close_code == rfc::QUIC_ERR_PROTOCOL_VIOLATION);

    // 2. Path ID exceeding local_max_path_id rejected with PROTOCOL_VIOLATION.
    var conn2 = quic::new_server_connection([0x22; 8]);
    conn2.state = quic::QuicConnState.Established;
    conn2.mp.negotiated = true;
    conn2.mp.local_max_path_id = 2;
    conn2.mp.remote_initial_max_path = 2;
    var f_hi: u8[..32] = [];
    assert(quic::encode_path_status_frame(3, quic::QuicPathStatus.Available, 0, f_hi));
    let r2 = quic::process_payload(conn2, f_hi[..], quic::QuicHeaderType.OneRtt, 1000);
    assert(!r2.handled && conn2.close_code == rfc::QUIC_ERR_PROTOCOL_VIOLATION);

    // 3. MAX_PATH_ID shrink below initial_max_path_id rejected with PROTOCOL_VIOLATION.
    var conn3 = quic::new_server_connection([0x33; 8]);
    conn3.state = quic::QuicConnState.Established;
    conn3.mp.negotiated = true;
    conn3.mp.local_max_path_id = 4;
    conn3.mp.remote_initial_max_path = 4;
    var f_sh: u8[..32] = [];
    assert(quic::encode_max_path_id_frame(2, f_sh));
    let r3 = quic::process_payload(conn3, f_sh[..], quic::QuicHeaderType.OneRtt, 1000);
    assert(!r3.handled && conn3.close_code == rfc::QUIC_ERR_PROTOCOL_VIOLATION);

    // 4. PATH_NEW_CONNECTION_ID with retire_prior_to > seq rejected with FRAME_ENCODING (RFC 9000 §19.15).
    var conn4 = quic::new_server_connection([0x44; 8]);
    conn4.state = quic::QuicConnState.Established;
    conn4.mp.negotiated = true;
    conn4.mp.local_max_path_id = 4;
    var f_cid: u8[..64] = [];
    let _ = rfc::encode_varint(rfc::QUIC_FRAME_PATH_NEW_CONNECTION_ID, f_cid);
    let _ = rfc::encode_varint(1, f_cid);
    let _ = rfc::encode_varint(1, f_cid);
    let _ = rfc::encode_varint(2, f_cid);
    let _ = f_cid.try_push(4);
    let cid_bad: u8[4] = [0x01, 0x02, 0x03, 0x04];
    let _ = f_cid.try_append(cid_bad[..]);
    let tok_bad: u8[16] = [0xBB; 16];
    let _ = f_cid.try_append(tok_bad[..]);
    let r4 = quic::process_payload(conn4, f_cid[..], quic::QuicHeaderType.OneRtt, 1000);
    assert(!r4.handled && conn4.close_code == rfc::QUIC_ERR_FRAME_ENCODING);
}

fn main() {
    test_multipath_tp_nonce_and_codecs();
    test_live_multipath_lifecycle_and_failover();
    test_multipath_security_bounds();
    print("CHECK_QUIC_MULTIPATH_OK\n");
}

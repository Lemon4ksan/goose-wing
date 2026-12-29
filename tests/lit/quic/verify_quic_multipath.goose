// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Verification of Multipath QUIC (draft-ietf-quic-multipath-21): TP 0x3e (INITIAL_MAX_PATH_ID),
// 96-bit PPN AEAD nonce, PATH_* wire codecs, endpoint multi-path lifecycle, and security bounds.
// RUN: goose build -O2 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s
// CHECK: CHECK_QUIC_MULTIPATH_OK

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace core = wing_core;
namespace tls = wing_tls;
namespace quic = wing_quic;
namespace quic_internal = wing_quic_internal;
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
        client_priv_seed: seed_c,
        sni_mode:         tls::TlsSniMode.Omit,
        server_cert_type: tls::CertificateType.RawPublicKey,
        client_cert_type: tls::CertificateType.RawPublicKey,
        verify_mode:      tls::QuicClientVerifyMode.VerifyRawPublicKeyMatch,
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

fn test_mp_replay_after_eviction() {
    var srv = quic::new_server_connection([0x11; 8]);
    srv.state = quic::QuicConnState.Established;
    srv.mp.negotiated = true;
    srv.mp.local_max_path_id = 4;
    srv.mp.effective_max_path_id = 4;
    let p_idx = quic::mp_ensure_path_slot(srv.mp, 1);
    assert(p_idx >= 0);
    let p1_cid: u8[8] = [0xC1; 8];
    assert(srv.mp.paths[p_idx].local_cid.try_set(p1_cid[..]));

    let hp_k:    u8[16] = [0x21; 16];
    let aead_k:  u8[16] = [0x31; 16];
    let aead_iv: u8[12] = [0x41; 12];
    let cs = rfc::TLS_CIPHER_AES_128_GCM_SHA256;
    assert(quic::install_keys(srv.app_space, hp_k[..], aead_k[..], aead_iv[..], cs));
    var tx_sp = quic::PnSpaceState { .. };
    assert(quic::install_keys(tx_sp, hp_k[..], aead_k[..], aead_iv[..], cs));

    let ping_pl: u8[4] = [0x01, 0x00, 0x00, 0x00];
    var hdr = quic::QuicHeader {
        header_type:   quic::QuicHeaderType.OneRtt,
        version:       rfc::QUIC_VERSION_1,
        packet_number: 0,
        ..
    };
    assert(hdr.dcid.try_set(p1_cid[..]));

    var pkt: u8[..128] = [];
    var ack_out = quic::AckFrame { .. };
    assert(quic::seal_packet(tx_sp, hdr, 2, ping_pl[..], pkt, 1));
    let r0 = quic::process_datagram(srv, pkt[..], 1000, ack_out);
    assert(r0.handled);

    for i in 1..64 {
        pkt.clear();
        hdr.packet_number = (i as u64) * 2;
        assert(quic::seal_packet(tx_sp, hdr, 2, ping_pl[..], pkt, 1));
        let ri = quic::process_datagram(srv, pkt[..], 1000 + (i as u64), ack_out);
        assert(ri.handled);
    }

    pkt.clear();
    hdr.packet_number = 128;
    assert(quic::seal_packet(tx_sp, hdr, 2, ping_pl[..], pkt, 1));
    let r128 = quic::process_datagram(srv, pkt[..], 2000, ack_out);
    assert(r128.handled && srv.mp.paths[p_idx].rx_has_min_tracked_pn);

    pkt.clear();
    hdr.packet_number = 3;
    assert(quic::seal_packet(tx_sp, hdr, 2, ping_pl[..], pkt, 1));
    let r3 = quic::process_datagram(srv, pkt[..], 2001, ack_out);
    assert(r3.handled && srv.mp.paths[p_idx].rx_recv_ranges.len == 63);

    pkt.clear();
    hdr.packet_number = 0;
    assert(quic::seal_packet(tx_sp, hdr, 2, ping_pl[..], pkt, 1));
    let r_rep = quic::process_datagram(srv, pkt[..], 2002, ack_out);
    assert(!r_rep.handled);

    // Spoofed long-header Handshake packet carrying path 1 CID must be ignored, not close conn.
    var spoof_hs: u8[..64] = [];
    let hs_hdr:  u8[15] = [0xE1, 0x00, 0x00, 0x00, 0x01, 0x08, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0x08];
    let hs_tail: u8[26] = [0xEE; 26];
    assert(spoof_hs.try_append(hs_hdr[..]) && spoof_hs.try_push(0x18));
    assert(spoof_hs.try_append(hs_tail[..]));
    let r_spoof = quic::process_datagram(srv, spoof_hs[..], 2003, ack_out);
    assert(!r_spoof.handled && srv.state == quic::QuicConnState.Established && srv.close_code == 0);
}

fn test_mp_abandoned_extra_and_event_caps() {
    var conn = quic::new_server_connection([0x55; 8]);
    conn.state = quic::QuicConnState.Established;
    conn.mp.negotiated = true;
    conn.mp.local_max_path_id = 200;
    conn.mp.effective_max_path_id = 200;

    // Active non-abandoned path 64 must stay open while 65..99 are abandoned and floor advances.
    let active_idx = quic::mp_ensure_path_slot(conn.mp, 64);
    assert(active_idx >= 0);
    for k in 35 {
        assert(quic::mp_mark_path_abandoned(conn.mp, 65 + (k as u64)));
    }
    assert(!quic::mp_is_path_abandoned(conn.mp, 64));
    assert(quic::mp_is_path_abandoned(conn.mp, 99));
    assert(!quic::mp_is_path_abandoned(conn.mp, 100));

    // Once path 64 is abandoned and its slot is reclaimed, floor preserves abandonment forever.
    assert(quic::mp_mark_path_abandoned(conn.mp, 64));
    conn.mp.paths[active_idx].local_abandoned = true;
    assert(quic::mp_is_path_abandoned(conn.mp, 64));
    conn.mp.paths[active_idx].active = false;
    assert(quic::mp_is_path_abandoned(conn.mp, 64));
    assert(quic::mp_ensure_path_slot(conn.mp, 64) == -1);

    var f_cid: u8[..64] = [];
    let cid_64: u8[4]  = [0x64, 0x00, 0x00, 0x01];
    let tok_64: u8[16] = [0xCC; 16];
    assert(quic::encode_path_new_conn_id_frame(64, 0, 0, cid_64[..], tok_64, f_cid));
    let r_cid = quic::process_payload(conn, f_cid[..], quic::QuicHeaderType.OneRtt, 3000);
    assert(r_cid.handled && quic::mp_find_path_slot(conn.mp, 64) == -1);
}

fn test_mp_endpoint_spoof_and_abandon_flood() {
    let seed_c: u8[32] = [0x61; 32];
    let seed_s: u8[32] = [0x62; 32];
    var ep_c = quic::QuicEndpoint { .. };
    var ep_s = quic::QuicEndpoint { .. };
    var tls_cli = tls::ClientHandshakeConfig { .. };
    setup_mp_rpk_endpoints(seed_c, seed_s, 4, 4, ep_c, ep_s, tls_cli);
    defer quic::quic_endpoint_close(ep_c);
    defer quic::quic_endpoint_close(ep_s);

    var now_ns: u64 = 2000000000;
    let cid_c, ok_d = quic::quic_endpoint_dial(ep_c, "127.0.0.2", 5202, ALPN_MP_P2P, tls_cli, now_ns);
    assert(ok_d);
    var st_c = MpStats { .. };
    var st_s = MpStats { .. };
    pump_mp_pair(ep_c, st_c, ep_s, st_s, now_ns);
    assert(st_c.cli_hs && st_s.srv_hs);

    let pid1, ok_p1 = quic::quic_endpoint_open_path(ep_c, cid_c, "127.0.0.10", 6001);
    assert(ok_p1 && pid1 == 1);
    pump_mp_pair(ep_c, st_c, ep_s, st_s, now_ns);
    assert(st_s.opened_cnt == 1);

    let s_cidx = quic::find_ep_conn_idx_by_id(ep_s.slot_idx, ep_s.generation, st_s.srv_cid);
    assert(s_cidx >= 0);
    let s_p1 = quic::mp_find_path_slot(quic::g_quic_ep_conns[s_cidx].value.conn.mp, 1);
    assert(s_p1 >= 0);
    var spoof_hs: u8[..64] = [];
    let p1_lcid = quic::g_quic_ep_conns[s_cidx].value.conn.mp.paths[s_p1].local_cid;
    let hs_pfx: u8[5] = [0xE1, 0x00, 0x00, 0x00, 0x01];
    assert(spoof_hs.try_append(hs_pfx[..]) && spoof_hs.try_push(p1_lcid.len as u8));
    assert(spoof_hs.try_append(p1_lcid[..]) && spoof_hs.try_push(4));
    let scid_att: u8[4]  = [0xAA, 0xBB, 0xCC, 0xDD];
    let junk:     u8[22] = [0x5A; 22];
    assert(spoof_hs.try_append(scid_att[..]) && spoof_hs.try_push(0x16) && spoof_hs.try_append(junk[..]));
    assert(!quic::quic_endpoint_feed_datagram(ep_s, spoof_hs[..], "127.0.0.99", 9999, now_ns));
    assert(quic::quic_endpoint_send_datagram(ep_c, cid_c, "still-alive", 1));
    pump_mp_pair(ep_c, st_c, ep_s, st_s, now_ns);
    assert(st_s.dgram_cnt == 1 && !st_s.closed);

    // Pack 12 repeated PATH_ABANDON(1) frames in one 1-RTT packet -> at most 1 PathAbandoned event.
    let c_cidx = quic::find_ep_conn_idx_by_id(ep_c.slot_idx, ep_c.generation, cid_c);
    assert(c_cidx >= 0);
    var ab_plain: u8[..128] = [];
    for _ in 12 {
        assert(quic::encode_path_abandon_frame(1, 7, ab_plain));
    }
    let ab_pn = quic::g_quic_ep_conns[c_cidx].value.conn.mp.paths[1].next_tx_pn;
    quic::g_quic_ep_conns[c_cidx].value.conn.mp.paths[1].next_tx_pn = ab_pn + 1;
    var ab_hdr = quic::QuicHeader {
        header_type:   quic::QuicHeaderType.OneRtt,
        version:       rfc::QUIC_VERSION_1,
        packet_number: ab_pn,
        ..
    };
    assert(ab_hdr.dcid.try_set(p1_lcid[..]));
    var ab_pkt: u8[..256] = [];
    assert(quic::seal_packet(quic::g_quic_ep_conns[c_cidx].value.conn.tx_app_space, ab_hdr, 2, ab_plain[..], ab_pkt, 1));
    assert(quic::quic_endpoint_feed_datagram(ep_s, ab_pkt[..], "127.0.0.10", 6001, now_ns));
    drain_mp_events(ep_s, st_s, true);
    assert(st_s.aband_cnt == 1);

    // Unpolled PathOpened/PathAbandoned/PathStatusChanged events cap at QUIC_EP_MAX_CONN_ADDR_EV.
    for k in 24 {
        quic::enqueue_ep_mp_event(
            quic::g_quic_ep_endpoints[ep_s.slot_idx].value, quic::g_quic_ep_conns[s_cidx].value,
            quic::QuicEndpointEventKind.PathAbandoned, 10 + (k as u64),
            quic::QuicPathStatus.Backup, "", 0, 0,
        );
    }
    assert(quic::g_quic_ep_conns[s_cidx].value.pending_addr_events == quic::QUIC_EP_MAX_CONN_ADDR_EV);
    assert(quic::quic_endpoint_conn_drop_stats(ep_s, st_s.srv_cid).addr_events == 8);
    var ev_cap = quic::QuicEndpointEvent { .. };
    var polled_cnt: u16 = 0;
    while quic::quic_endpoint_poll_event(ep_s, ev_cap) {
        polled_cnt += 1;
    }
    assert(polled_cnt == quic::QUIC_EP_MAX_CONN_ADDR_EV);
    assert(quic::g_quic_ep_conns[s_cidx].value.pending_addr_events == 0);
}

fn test_mp_abandon_blocks_path_response_reactivation() {
    let seed_c: u8[32] = [0x71; 32];
    let seed_s: u8[32] = [0x72; 32];
    var ep_c = quic::QuicEndpoint { .. };
    var ep_s = quic::QuicEndpoint { .. };
    var tls_cli = tls::ClientHandshakeConfig { .. };
    setup_mp_rpk_endpoints(seed_c, seed_s, 4, 4, ep_c, ep_s, tls_cli);
    defer quic::quic_endpoint_close(ep_c);
    defer quic::quic_endpoint_close(ep_s);

    var now_ns: u64 = 3000000000;
    let cid_c, ok_d = quic::quic_endpoint_dial(ep_c, "127.0.0.2", 5202, ALPN_MP_P2P, tls_cli, now_ns);
    assert(ok_d);
    var st_c = MpStats { .. };
    var st_s = MpStats { .. };
    pump_mp_pair(ep_c, st_c, ep_s, st_s, now_ns);
    assert(st_c.cli_hs && st_s.srv_hs);

    let pid1, ok_p1 = quic::quic_endpoint_open_path(ep_c, cid_c, "127.0.0.10", 6001);
    assert(ok_p1 && pid1 == 1);
    let c_cidx = quic::find_ep_conn_idx_by_id(ep_c.slot_idx, ep_c.generation, cid_c);
    assert(c_cidx >= 0);
    let c_p1 = quic::mp_find_path_slot(quic::g_quic_ep_conns[c_cidx].value.conn.mp, 1);
    assert(c_p1 >= 0);
    let saved_chal = copy(quic::g_quic_ep_conns[c_cidx].value.conn.mp.paths[c_p1].challenge_data);
    assert(quic::g_quic_ep_conns[c_cidx].value.conn.mp.paths[c_p1].has_challenge);

    // Abandon before PATH_RESPONSE arrives: challenge cleared, lifecycle Draining.
    assert(quic::quic_endpoint_abandon_path(ep_c, cid_c, 1, 9));
    assert(!quic::g_quic_ep_conns[c_cidx].value.conn.mp.paths[c_p1].has_challenge);
    assert(quic::g_quic_ep_conns[c_cidx].value.conn.mp.paths[c_p1].lifecycle == quic::QuicMpPathLifecycle.Draining);

    // Peer sends matching PATH_RESPONSE + PATH_CHALLENGE on draining path 1 -> must NOT reactivate.
    let s_cidx = quic::find_ep_conn_idx_by_id(ep_s.slot_idx, ep_s.generation, st_s.srv_cid);
    assert(s_cidx >= 0);
    let s_p1 = quic::mp_find_path_slot(quic::g_quic_ep_conns[s_cidx].value.conn.mp, 1);
    assert(s_p1 >= 0);
    let c_lcid = copy(quic::g_quic_ep_conns[c_cidx].value.conn.mp.paths[c_p1].local_cid);
    let p_chal: u8[8] = [0x99; 8];
    var f_buf: u8[..64] = [];
    assert(quic::encode_path_response_frame(saved_chal, f_buf));
    assert(quic::encode_path_challenge_frame(p_chal, f_buf));
    let pn_s = quic::g_quic_ep_conns[s_cidx].value.conn.mp.paths[s_p1].next_tx_pn;
    quic::g_quic_ep_conns[s_cidx].value.conn.mp.paths[s_p1].next_tx_pn = pn_s + 1;
    var r_hdr = quic::QuicHeader {
        header_type:   quic::QuicHeaderType.OneRtt,
        version:       rfc::QUIC_VERSION_1,
        packet_number: pn_s,
        ..
    };
    assert(r_hdr.dcid.try_set(c_lcid[..]));
    var r_pkt: u8[..128] = [];
    assert(quic::seal_packet(quic::g_quic_ep_conns[s_cidx].value.conn.tx_app_space, r_hdr, 2, f_buf[..], r_pkt, 1));
    assert(quic::quic_endpoint_feed_datagram(ep_c, r_pkt[..], "127.0.0.10", 5211, now_ns));
    drain_mp_events(ep_c, st_c, false);

    let slot_after .= quic::g_quic_ep_conns[c_cidx].value.conn.mp.paths[c_p1];
    assert(slot_after.lifecycle == quic::QuicMpPathLifecycle.Draining);
    assert(!slot_after.validated && !slot_after.has_challenge && !slot_after.has_resp && st_c.opened_cnt == 0);

    // Timeout drains and reclaims slot cleanly.
    quic::quic_endpoint_on_timeout(ep_c, now_ns);
    let drain_dl = quic::g_quic_ep_conns[c_cidx].value.conn.mp.paths[c_p1].drain_deadline_ns;
    assert(drain_dl > 0);
    quic::quic_endpoint_on_timeout(ep_c, drain_dl + 1);
    assert(!quic::g_quic_ep_conns[c_cidx].value.conn.mp.paths[c_p1].active);
    assert(quic::g_quic_ep_conns[c_cidx].value.conn.mp.paths[c_p1].lifecycle == quic::QuicMpPathLifecycle.Abandoned);
}

fn test_mp_cid_rotation_no_map_leak() {
    let cid_count_before = quic::g_quic_ep_cid_count;
    let seed_c: u8[32] = [0x81; 32];
    let seed_s: u8[32] = [0x82; 32];
    var ep_c = quic::QuicEndpoint { .. };
    var ep_s = quic::QuicEndpoint { .. };
    var tls_cli = tls::ClientHandshakeConfig { .. };
    setup_mp_rpk_endpoints(seed_c, seed_s, 4, 4, ep_c, ep_s, tls_cli);

    var now_ns: u64 = 4000000000;
    let cid_c, ok_d = quic::quic_endpoint_dial(ep_c, "127.0.0.2", 5202, ALPN_MP_P2P, tls_cli, now_ns);
    assert(ok_d);
    var st_c = MpStats { .. };
    var st_s = MpStats { .. };
    pump_mp_pair(ep_c, st_c, ep_s, st_s, now_ns);
    assert(st_c.cli_hs && st_s.srv_hs);
    let pid1, ok_p1 = quic::quic_endpoint_open_path(ep_c, cid_c, "127.0.0.10", 6001);
    assert(ok_p1 && pid1 == 1);
    pump_mp_pair(ep_c, st_c, ep_s, st_s, now_ns);

    let c_cidx = quic::find_ep_conn_idx_by_id(ep_c.slot_idx, ep_c.generation, cid_c);
    let s_cidx = quic::find_ep_conn_idx_by_id(ep_s.slot_idx, ep_s.generation, st_s.srv_cid);
    assert(c_cidx >= 0 && s_cidx >= 0);
    let s_p1 = quic::mp_find_path_slot(quic::g_quic_ep_conns[s_cidx].value.conn.mp, 1);
    assert(s_p1 >= 0);
    let s_scid = copy(quic::g_quic_ep_conns[s_cidx].value.conn.scid);
    let base_count = quic::g_quic_ep_cid_count;
    let base_map_cap = quic::g_quic_ep_cid_map.len;
    let init_cid = copy(quic::g_quic_ep_conns[s_cidx].value.conn.mp.paths[s_p1].local_cid);
    let init_hit = quic_internal::ep_cid_map_find(
        quic::g_quic_ep_cid_map, ep_s.slot_idx, ep_s.generation, init_cid[..],
    );
    assert(init_hit == s_cidx);

    for iter in 250 {
        let p_slot .= quic::g_quic_ep_conns[s_cidx].value.conn.mp.paths[s_p1];
        let prev_cid = copy(p_slot.local_cid);
        let prev_seq = p_slot.local_cid_seq;
        var f_ret: u8[..32] = [];
        assert(quic::encode_path_retire_conn_id_frame(1, prev_seq, f_ret));
        let pn = quic::g_quic_ep_conns[c_cidx].value.next_tx_pn_app;
        quic::g_quic_ep_conns[c_cidx].value.next_tx_pn_app = pn + 1;
        var hdr = quic::QuicHeader {
            header_type: quic::QuicHeaderType.OneRtt, version: rfc::QUIC_VERSION_1, packet_number: pn, ..
        };
        assert(hdr.dcid.try_set(s_scid[..]));
        var pkt: u8[..128] = [];
        assert(quic::seal_packet(quic::g_quic_ep_conns[c_cidx].value.conn.tx_app_space, hdr, 2, f_ret[..], pkt, 0));
        assert(quic::quic_endpoint_feed_datagram(ep_s, pkt[..], "127.0.0.2", 5202, now_ns + (iter as u64)));
        let after .= quic::g_quic_ep_conns[s_cidx].value.conn.mp.paths[s_p1];
        assert(after.local_cid_seq == prev_seq + 1 && !after.local_cid_retired);
        assert(!core::ct_eq_bytes(after.local_cid[..], prev_cid[..]));
        let old_hit = quic_internal::ep_cid_map_find(
            quic::g_quic_ep_cid_map, ep_s.slot_idx, ep_s.generation, prev_cid[..],
        );
        let new_hit = quic_internal::ep_cid_map_find(
            quic::g_quic_ep_cid_map, ep_s.slot_idx, ep_s.generation, after.local_cid[..],
        );
        assert(old_hit < 0 && new_hit == s_cidx);
        assert(quic::g_quic_ep_cid_count == base_count && quic::g_quic_ep_cid_map.len == base_map_cap);
    }

    verify_mp_cid_drain_and_close(
        ep_c, ep_s, st_s.srv_cid, s_cidx, s_p1, s_scid[..], now_ns, base_count, cid_count_before,
    );
}

fn verify_mp_cid_drain_and_close(
    ep_c:             quic::QuicEndpoint&,
    ep_s:             quic::QuicEndpoint&,
    srv_cid:          u64,
    s_cidx:           i64,
    s_p1:             i64,
    s_scid:           const u8[:],
    now_ns:           u64,
    base_count:       i64,
    cid_count_before: i64,
) {
    let final_cid = copy(quic::g_quic_ep_conns[s_cidx].value.conn.mp.paths[s_p1].local_cid);
    assert(quic::quic_endpoint_abandon_path(ep_s, srv_cid, 1, 0));
    quic::quic_endpoint_on_timeout(ep_s, now_ns + 1000);
    let dl = quic::g_quic_ep_conns[s_cidx].value.conn.mp.paths[s_p1].drain_deadline_ns;
    assert(dl > 0);
    quic::quic_endpoint_on_timeout(ep_s, dl + 1);
    assert(quic::g_quic_ep_conns[s_cidx].value.conn.mp.paths[s_p1].local_cid.len == 0);
    let drained_hit = quic_internal::ep_cid_map_find(
        quic::g_quic_ep_cid_map, ep_s.slot_idx, ep_s.generation, final_cid[..],
    );
    assert(drained_hit < 0 && quic::g_quic_ep_cid_count == base_count - 1);

    quic::quic_endpoint_close(ep_c);
    quic::quic_endpoint_close(ep_s);
    assert(quic::g_quic_ep_cid_count == cid_count_before);
    let scid_hit = quic_internal::ep_cid_map_find(
        quic::g_quic_ep_cid_map, ep_s.slot_idx, ep_s.generation, s_scid,
    );
    let final_hit = quic_internal::ep_cid_map_find(
        quic::g_quic_ep_cid_map, ep_s.slot_idx, ep_s.generation, final_cid[..],
    );
    assert(scid_hit < 0 && final_hit < 0);
}

fn main() {
    test_multipath_tp_nonce_and_codecs();
    test_live_multipath_lifecycle_and_failover();
    test_multipath_security_bounds();
    test_mp_replay_after_eviction();
    test_mp_abandoned_extra_and_event_caps();
    test_mp_endpoint_spoof_and_abandon_flood();
    test_mp_abandon_blocks_path_response_reactivation();
    test_mp_cid_rotation_no_map_leak();
    print("CHECK_QUIC_MULTIPATH_OK\n");
}

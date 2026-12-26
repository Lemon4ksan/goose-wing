// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Regression suite for QUIC & HTTP/3 security alerts (#356-#357, #365-#377).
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
namespace http3 = wing_http3;
namespace quic = wing_quic;
namespace quic_internal = wing_quic_internal;
namespace rfc = wing_rfc;
namespace tls = wing_tls;

const SCAN_ALPN_P2P: const u8[:] = "\x08scan/p2p";

const SCAN_ED25519_SPKI_PFX: const u8[12] = [
    0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00,
];

fn make_scan_rpk_spki(seed: const u8[32]&, out_spki: u8[44]&) {
    let pk = core::ed25519_public_key(seed);
    for i in 12 { out_spki[i] = SCAN_ED25519_SPKI_PFX[i]; }
    for i in 32 { out_spki[12 + i] = pk[i]; }
}

fn make_scan_ep_cfg(
    seed:              const u8[32]&,
    spki:              const u8[44]&,
    enable_multipath:  bool = false,
    initial_max_paths: u64  = 0,
    idle_timeout_ms:   u64  = 30000,
    max_dgram_sz:      u64  = 0,
) -> quic::QuicEndpointConfig {
    var creds = quic::QuicEndpointCreds {
        kind:        quic::QuicEndpointCredsKind.Rpk,
        priv_seed:   seed,
        client_auth: tls::QuicClientAuthMode.RequireRawPublicKey,
        ..
    };
    assert(creds.spki_der.try_set(spki[..]));
    var cfg = quic::QuicEndpointConfig {
        accept_incoming:         true,
        max_conns:               16,
        idle_timeout_ms:         idle_timeout_ms,
        max_datagram_frame_size: max_dgram_sz,
        default_creds:           creds,
        enable_multipath:        enable_multipath,
        initial_max_path_id:     initial_max_paths,
        ..
    };
    assert(cfg.alpn_wire.try_set(SCAN_ALPN_P2P));
    return cfg;
}

fn make_scan_cli_tls_cfg(
    cli_seed: const u8[32]&,
    cli_spki: const u8[44]&,
    srv_spki: const u8[44]&,
) -> tls::ClientHandshakeConfig {
    var cfg = tls::ClientHandshakeConfig {
        client_priv_seed: cli_seed,
        sni_mode:         tls::TlsSniMode.Omit,
        server_cert_type: tls::CertificateType.RawPublicKey,
        client_cert_type: tls::CertificateType.RawPublicKey,
        verify_mode:      tls::QuicClientVerifyMode.VerifyRawPublicKeyMatch,
        ..
    };
    assert(cfg.client_cert_der.try_set(cli_spki[..]));
    assert(cfg.expected_peer_spki.try_set(srv_spki[..]));
    return cfg;
}

fn drain_scan_ep_events(
    ep:         quic::QuicEndpoint&,
    cli_hs:     bool&,
    srv_hs:     bool&,
    srv_cid:    u64&,
    closed_cnt: u32&,
) {
    var ev = quic::QuicEndpointEvent { .. };
    while quic::quic_endpoint_poll_event(ep, ev) {
        if ev.kind == quic::QuicEndpointEventKind.HandshakeComplete {
            if ev.is_client {
                cli_hs = true;
            } else {
                srv_hs = true;
                srv_cid = ev.conn_id;
            }
        } else if ev.kind == quic::QuicEndpointEventKind.ConnectionClosed {
            closed_cnt += 1;
        }
    }
}

fn setup_scan_ep_pair(
    cli_ep:            quic::QuicEndpoint&,
    srv_ep:            quic::QuicEndpoint&,
    cli_cid:           u64&,
    srv_cid:           u64&,
    now_ns:            u64&,
    enable_multipath:  bool = false,
    initial_max_paths: u64  = 0,
    idle_timeout_ms:   u64  = 30000,
    max_dgram_sz:      u64  = 0,
) {
    let cli_seed: u8[32] = [0x11; 32];
    let srv_seed: u8[32] = [0x22; 32];
    var cli_spki: u8[44] = [0; 44];
    var srv_spki: u8[44] = [0; 44];
    make_scan_rpk_spki(cli_seed, cli_spki);
    make_scan_rpk_spki(srv_seed, srv_spki);

    let cli_cfg = make_scan_ep_cfg(
        cli_seed, cli_spki, enable_multipath, initial_max_paths, idle_timeout_ms, max_dgram_sz,
    );
    let srv_cfg = make_scan_ep_cfg(
        srv_seed, srv_spki, enable_multipath, initial_max_paths, idle_timeout_ms, max_dgram_sz,
    );
    var ok_cli = false;
    var ok_srv = false;
    cli_ep, ok_cli = quic::quic_endpoint_open(cli_cfg);
    srv_ep, ok_srv = quic::quic_endpoint_open(srv_cfg);
    assert(ok_cli && ok_srv);

    let tls_cfg = make_scan_cli_tls_cfg(cli_seed, cli_spki, srv_spki);
    var ok_dial = false;
    cli_cid, ok_dial = quic::quic_endpoint_dial(cli_ep, "127.0.0.1", 4433, SCAN_ALPN_P2P, tls_cfg, now_ns);
    assert(ok_dial);

    var cli_hs = false;
    var srv_hs = false;
    var closed_cnt: u32        = 0;
    var pkt:        u8[..1500] = [];
    var dst_ip:     u8[..64]   = [];
    var dst_port:   u16        = 0;
    for _ in 32 {
        var moved = false;
        while quic::quic_endpoint_poll_transmit(cli_ep, now_ns, pkt, dst_ip, dst_port) {
            let _ = quic::quic_endpoint_feed_datagram(srv_ep, pkt[..], "127.0.0.1", 55000, now_ns);
            moved = true;
        }
        while quic::quic_endpoint_poll_transmit(srv_ep, now_ns, pkt, dst_ip, dst_port) {
            let _ = quic::quic_endpoint_feed_datagram(cli_ep, pkt[..], "127.0.0.1", 4433, now_ns);
            moved = true;
        }
        drain_scan_ep_events(cli_ep, cli_hs, srv_hs, srv_cid, closed_cnt);
        drain_scan_ep_events(srv_ep, cli_hs, srv_hs, srv_cid, closed_cnt);
        now_ns += 1000000;
        if !moved && cli_hs && srv_hs { break; }
    }
    assert(cli_hs && srv_hs && srv_cid != 0 && closed_cnt == 0);
}

fn find_ep_slot_by_cid(conn_id: u64) -> i64 {
    for i in quic::g_quic_ep_conns.len {
        let c .= quic::g_quic_ep_conns[i].value;
        if c.active && c.conn_id == conn_id {
            return i;
        }
    }
    return -1;
}

// #357: Server H3 connection rejects client-sent server-bidi WebTransport stream IDs and > varint max.
fn test_alert_357_h3_stream_creation(t: lit::T&) {
    t.run("Server rejects server-initiated bidi stream ID even with WebTransport") { sub =>
        var settings = rfc::H3Settings { enable_webtransport: 1, .. };
        var srv = http3::new_server_connection(settings);
        srv.peer_settings = settings;
        let err = http3::handle_stream_data(srv, 1, true, "hello", false);
        sub.assert_eq(err, rfc::H3_ERR_STREAM_CREATION, "server rejects (stream_id & 3)==1");
        sub.assert_eq(srv.streams.len, 0, "no StreamEntry allocated");
        http3::close_connection(srv);
    };

    t.run("Rejects stream_id above QUIC_VARINT_MAX and allows WT bidi on client") { sub =>
        var settings = rfc::H3Settings { enable_webtransport: 1, .. };
        var srv = http3::new_server_connection(settings);
        let err_ov = http3::handle_stream_data(srv, rfc::QUIC_VARINT_MAX + 1, true, "x", false);
        sub.assert_eq(err_ov, rfc::H3_ERR_STREAM_CREATION, "rejects > QUIC_VARINT_MAX");
        http3::close_connection(srv);

        var cli = http3::new_client_connection(settings);
        cli.peer_settings = settings;
        let err_ok = http3::handle_stream_data(cli, 1, true, "", false);
        sub.assert_eq(err_ok, rfc::H3_ERR_NO_ERROR, "client accepts server WT bidi");
        sub.assert_eq(cli.streams.len, 1, "client allocates WT stream");
        http3::close_connection(cli);
    };
}

// #356: Peer QPACK decoder instructions before encoder activation must not cancel inbound blocked streams.
fn test_alert_356_qpack_decoder_isolation(t: lit::T&) {
    t.run("Stream cancellation on QPACK decoder stream leaves pre-activation blocked stream intact") { sub =>
        var settings = rfc::H3Settings {
            qpack_max_table_capacity: 256,
            qpack_blocked_streams:    4,
            ..
        };
        var conn = http3::new_server_connection(settings);
        defer http3::close_connection(conn);

        var out_fields: http3::HeaderField[..8] = [];
        // RIC=1 > insert_count=0 blocks stream 4 on conn.qpack_table (inbound decoder table pre-activation).
        let q_err = http3::decode_or_block_qpack_section(conn.qpack_table, 4, [0x02, 0x00, 0xD1], out_fields);
        sub.assert_true(q_err == http3::QpackError.StreamBlocked, "RIC > insert_count blocks stream 4");
        sub.assert_eq(conn.qpack_table.blocked_streams.len, 1, "blocked stream recorded on inbound table");

        // Peer opens QPACK decoder uni stream (type 0x03) and sends Stream Cancellation for stream 4 (0x44).
        let dec_err = http3::handle_stream_data(conn, 6, false, [0x03, 0x44], false);
        sub.assert_eq(dec_err, rfc::H3_ERR_NO_ERROR, "decoder instruction accepted pre-activation");
        sub.assert_true(http3::qpack_is_stream_blocked(conn.qpack_table, 4), "inbound blocked stream preserved");
        sub.assert_eq(conn.qpack_table.blocked_streams.len, 1, "blocked stream count preserved");
    };

    t.run("Decoder isolation preserves buffered blocked_wire and routes cancellation after activation") { sub =>
        var settings = rfc::H3Settings {
            qpack_max_table_capacity: 256,
            qpack_blocked_streams:    4,
            ..
        };
        var conn = http3::new_server_connection(settings);
        defer http3::close_connection(conn);

        // Send H3 HEADERS frame [type=0x01, len=0x03, payload=(0x02, 0x00, 0xD1)] on bidi stream 4.
        let hdr_err = http3::handle_stream_data(conn, 4, true, [0x01, 0x03, 0x02, 0x00, 0xD1], false);
        sub.assert_eq(hdr_err, rfc::H3_ERR_NO_ERROR, "blocked H3 HEADERS queued");
        sub.assert_eq(conn.streams.len, 1, "bidi stream created");
        sub.assert_true(conn.streams[0].blocked_wire.len > 0, "blocked_wire buffered");

        let pre_err = http3::handle_stream_data(conn, 6, false, [0x03, 0x44], false);
        sub.assert_eq(pre_err, rfc::H3_ERR_NO_ERROR, "pre-activation decoder cancel ok");
        sub.assert_true(http3::qpack_is_stream_blocked(conn.qpack_table, 4), "stream 4 still blocked");
        sub.assert_true(conn.streams[0].blocked_wire.len > 0, "blocked_wire still intact");

        sub.assert_true(http3::activate_qpack_dynamic_table(conn, 256), "encoder table activated");
        let post_err = http3::handle_stream_data(conn, 6, false, [0x44], false);
        sub.assert_eq(post_err, rfc::H3_ERR_NO_ERROR, "post-activation decoder cancel ok");
        sub.assert_false(http3::qpack_is_stream_blocked(conn.qpack_table, 4), "activated encoder table cancels");
    };
}

// #368: Unauthenticated/undersized/closing Initial datagrams must not inflate anti-amplification budget.
fn test_alert_368_unauth_initial_aa_budget(t: lit::T&) {
    t.run("Invalid and undersized Initial datagrams leave bytes_received and 3x AA credit at zero") { sub =>
        var conn = quic::new_server_connection("srv_scid");
        var ack = quic::AckFrame { .. };

        var short_init: u8[..128] = [0xC0; 64];
        let res_short = quic::process_datagram(conn, short_init[..], 1000, ack);
        sub.assert_false(res_short.handled, "undersized Initial rejected");
        sub.assert_eq(conn.bytes_received, 0 as u64, "bytes_received unchanged after short Initial");
        sub.assert_false(quic::can_send(conn, 1), "3x anti-amplification budget stays 0");

        var bad_init: u8[..1200] = [0xC0; 1200];
        let res_bad = quic::process_datagram(conn, bad_init[..], 2000, ack);
        sub.assert_false(res_bad.handled, "unauthenticated Initial rejected");
        sub.assert_eq(conn.bytes_received, 0 as u64, "bytes_received unchanged after bad Initial");
        sub.assert_false(quic::can_send(conn, 1), "no AA credit granted");

        conn.state = quic::QuicConnState.Closing;
        let res_closing = quic::process_datagram(conn, bad_init[..], 3000, ack);
        sub.assert_false(res_closing.handled, "Closing connection rejects datagram");
        sub.assert_eq(conn.bytes_received, 0 as u64, "bytes_received unchanged while Closing");
    };

    t.run("Authenticated process_datagram increments bytes_received by exact packet length") { sub =>
        let scid: u8[8] = [0x68; 8];
        var srv = quic::new_server_connection(scid[..]);
        srv.state = quic::QuicConnState.Established;
        var cli_tx = quic::PnSpaceState { space_id: quic::PnSpaceId.ApplicationData, .. };
        let k16: u8[16] = [0x3A; 16];
        let iv:  u8[12] = [0x4B; 12];
        sub.assert_true(quic::install_keys(srv.app_space, k16[..], k16[..], iv[..], 0x1301), "srv rx keys");
        sub.assert_true(quic::install_keys(cli_tx, k16[..], k16[..], iv[..], 0x1301), "cli tx keys");

        var plain: u8[..16] = [0x01];
        var hdr = quic::QuicHeader { header_type: quic::QuicHeaderType.OneRtt, packet_number: 0, .. };
        sub.assert_true(hdr.dcid.try_set(scid[..]), "set dcid");
        var pkt: u8[..256] = [];
        sub.assert_true(quic::seal_packet(cli_tx, hdr, 2, plain[..], pkt), "seal valid 1-RTT PING");

        var ack = quic::AckFrame { .. };
        let res_ok = quic::process_datagram(srv, pkt[..], 4000, ack);
        sub.assert_true(res_ok.handled, "authenticated packet handled");
        sub.assert_eq(srv.bytes_received, pkt.len as u64, "bytes_received incremented by exact pkt.len");
        sub.assert_true(quic::can_send(srv, (pkt.len as u64) * 3), "3x AA credit matches processed bytes");
    };
}

// #369: RESET_STREAM after DataRecvd FIN must not double-count bytes_read_total or deadlock reads.
fn test_alert_369_reset_after_fin_flow_control(t: lit::T&) {
    t.run("RESET_STREAM after DataRecvd FIN preserves single-counted read progress") { sub =>
        var fc = quic::new_flow_control(1000, 1000);
        var s = quic::QuicStream { stream_id: 0, recv_max_data: 1000, .. };

        let err1, ok1 = quic::record_recv_stream(fc, s, 0, 50);
        sub.assert_true(ok1 && err1 == rfc::QUIC_ERR_NO_ERROR, "record_recv_stream ok");
        let err2, ok2 = quic::on_recv_stream_frame(s, 0, 50, true);
        sub.assert_true(ok2 && err2 == rfc::QUIC_ERR_NO_ERROR, "FIN transitions to DataRecvd");
        sub.assert_true(s.recv_state == quic::QuicRecvState.DataRecvd, "stream in DataRecvd");

        let err3, ok3 = quic::record_recv_reset(fc, s, 50);
        sub.assert_true(ok3 && err3 == rfc::QUIC_ERR_NO_ERROR, "record_recv_reset ok at same final_size");
        let err4, ok4 = quic::on_recv_reset(s, 0, 50);
        sub.assert_true(ok4 && err4 == rfc::QUIC_ERR_NO_ERROR, "on_recv_reset keeps DataRecvd");
        sub.assert_true(s.recv_state == quic::QuicRecvState.DataRecvd, "still DataRecvd");
        sub.assert_eq(fc.bytes_read_total, 0 as u64, "bytes_read_total not prematurely retired");
        sub.assert_eq(s.recv_consumed, 0 as u64, "recv_consumed still 0 before app read");

        quic::on_app_read(fc, s, 50);
        let read_done = quic::on_app_read(s, 0);
        sub.assert_true(read_done, "buffered read transitions DataRecvd -> DataRead without deadlock");
        sub.assert_true(s.recv_state == quic::QuicRecvState.DataRead, "stream reached DataRead");
        sub.assert_eq(fc.bytes_read_total, 50 as u64, "bytes_read_total counted exactly once");
        sub.assert_eq(s.recv_consumed, 50 as u64, "recv_consumed == 50");
    };

    t.run("RESET_STREAM before FIN still retires unread bytes") { sub =>
        var fc = quic::new_flow_control(1000, 1000);
        var s = quic::QuicStream { stream_id: 0, recv_max_data: 1000, .. };
        let _, ok_r = quic::record_recv_reset(fc, s, 50);
        let _, ok_s = quic::on_recv_reset(s, 7, 50);
        sub.assert_true(ok_r && ok_s, "pre-FIN reset succeeds");
        sub.assert_eq(fc.bytes_read_total, 50 as u64, "unread bytes retired on Receive state");
        sub.assert_eq(s.recv_consumed, 50 as u64, "recv_consumed retired to final_size");
        sub.assert_true(s.recv_state == quic::QuicRecvState.ResetRecvd, "ResetRecvd state");
    };
}

fn mark_stream_terminal_for_test(tbl: quic::QuicStreamTable&, idx: i32) {
    let s .= tbl.streams[idx];
    s.send_state = quic::QuicSendState.DataRecvd;
    s.recv_state = quic::QuicRecvState.DataRead;
}

fn open_and_close_stream_range(
    tbl:        quic::QuicStreamTable&,
    start_ord:  u64,
    count:      i64,
    close_each: bool,
) -> bool {
    for k in count {
        let sid = (start_ord + (k as u64)) * 4;
        let idx, ok = quic::get_or_open_stream(tbl, sid);
        guard ok else { return false; }
        if close_each {
            mark_stream_terminal_for_test(tbl, idx);
        }
    }
    return true;
}

// #370: >64 closed stream evictions while stream 0 stays open must never drop evicted IDs or reopen them.
fn test_alert_370_closed_stream_eviction(t: lit::T&) {
    t.run("Evicted closed streams stay rejected past 64 evictions with stream 0 open") { sub =>
        var tbl = quic::new_stream_table(quic::QuicRole.Server);
        tbl.max_streams_bidi = 512;

        // Place stream 4 at slot 0 (closed) and stream 0 at slot 1 (kept open to pin retired_contiguous_ord).
        sub.assert_true(open_and_close_stream_range(tbl, 1, 1, true), "open/close stream 4");
        let idx0, ok0 = quic::get_or_open_stream(tbl, 0);
        sub.assert_true(ok0 && idx0 == 1, "open stream 0 at slot 1");
        sub.assert_true(open_and_close_stream_range(tbl, 2, 126, true), "fill remaining 126 slots");
        sub.assert_eq(tbl.streams.len, 128, "stream table full");

        // Evict 64 higher-ordinal closed streams while stream 0 remains open.
        sub.assert_true(open_and_close_stream_range(tbl, 128, 64, true), "64 evictions succeed");
        sub.assert_eq(tbl.evicted_closed_ids.len, 64, "evicted_closed_ids at capacity");
        sub.assert_eq(tbl.retired_contiguous_ord[0], 0 as u64, "retired_contiguous_ord pinned at 0");

        let _, ok_65 = quic::get_or_open_stream(tbl, 192 * 4);
        sub.assert_false(ok_65, "65th eviction rejected instead of dropping tracked closed ID");
        sub.assert_true(quic::is_evicted_closed_stream(tbl, 4), "stream 4 remains marked evicted");
        let _, ok_reopen = quic::get_or_open_stream(tbl, 4);
        sub.assert_false(ok_reopen, "closed stream 4 cannot be reopened");

        // Closing stream 0 at slot 1 allows validate_peer_stream_limit + sweep to reclaim and retire.
        mark_stream_terminal_for_test(tbl, 1);
        let _, ok_after0 = quic::get_or_open_stream(tbl, 192 * 4);
        sub.assert_true(ok_after0, "closing stream 0 unblocks eviction despite non-evictable slot 0");
        sub.assert_true(tbl.retired_contiguous_ord[0] > 1, "contiguous retired ordinal swept");
        let _, ok_reopen_after = quic::get_or_open_stream(tbl, 4);
        sub.assert_false(ok_reopen_after, "stream 4 still cannot be reopened after sweep");
    };
}

fn pump_cli_to_srv_scan(cli_ep: quic::QuicEndpoint&, srv_ep: quic::QuicEndpoint&, now_ns: u64&) {
    var pkt:      u8[..1500] = [];
    var dst_ip:   u8[..64]   = [];
    var dst_port: u16        = 0;
    for _ in 16 {
        var moved = false;
        while quic::quic_endpoint_poll_transmit(cli_ep, now_ns, pkt, dst_ip, dst_port) {
            let _ = quic::quic_endpoint_feed_datagram(srv_ep, pkt[..], "127.0.0.1", 55000, now_ns);
            moved = true;
        }
        now_ns += 1000000;
        if !moved { break; }
    }
}

// #372: ep_emit_and_commit_stream_frame must account conn.flow_ctrl.bytes_sent_total before advancing stream bytes_sent.
fn test_alert_372_ep_max_data_accounting(t: lit::T&) {
    t.run("Multi-stream egress enforces peer MAX_DATA via bytes_sent_total") { sub =>
        var cli_ep = quic::QuicEndpoint { .. };
        var srv_ep = quic::QuicEndpoint { .. };
        var cli_cid: u64 = 0;
        var srv_cid: u64 = 0;
        var now_ns:  u64 = 1000000000;
        setup_scan_ep_pair(cli_ep, srv_ep, cli_cid, srv_cid, now_ns);
        defer quic::quic_endpoint_close(cli_ep);
        defer quic::quic_endpoint_close(srv_ep);

        let cli_idx = find_ep_slot_by_cid(cli_cid);
        sub.assert_true(cli_idx >= 0, "client slot active");
        quic::g_quic_ep_conns[cli_idx].value.conn.flow_ctrl.max_data_remote = 100;

        let s0, ok0 = quic::quic_endpoint_open_bidi_stream(cli_ep, cli_cid);
        let s1, ok1 = quic::quic_endpoint_open_bidi_stream(cli_ep, cli_cid);
        sub.assert_true(ok0 && ok1, "open two bidi streams");

        var payload: u8[80] = [0x61; 80];
        let w0, w_ok0 = quic::quic_endpoint_stream_write(cli_ep, cli_cid, s0, payload[..], false);
        let w1, w_ok1 = quic::quic_endpoint_stream_write(cli_ep, cli_cid, s1, payload[..], false);
        sub.assert_true(w_ok0 && w_ok1 && w0 == 80 && w1 == 80, "buffered 160 bytes across two streams");

        pump_cli_to_srv_scan(cli_ep, srv_ep, now_ns);
        let fc .= quic::g_quic_ep_conns[cli_idx].value.conn.flow_ctrl;
        sub.assert_eq(fc.bytes_sent_total, 100 as u64, "bytes_sent_total capped at peer MAX_DATA=100");
        sub.assert_eq(quic::remaining_conn_credit(fc), 0 as u64, "remaining_conn_credit reaches 0");
        sub.assert_true(fc.is_data_blocked, "connection marked data blocked");
    };
}

// #373: Protocol error closing path must still emit CONNECTION_CLOSE when conn.state is already Closing.
fn test_alert_373_protocol_error_emits_close(t: lit::T&) {
    t.run("Inbound protocol error sets pending_close_tx and emits CONNECTION_CLOSE") { sub =>
        var cli_ep = quic::QuicEndpoint { .. };
        var srv_ep = quic::QuicEndpoint { .. };
        var cli_cid: u64 = 0;
        var srv_cid: u64 = 0;
        var now_ns:  u64 = 1000000000;
        setup_scan_ep_pair(cli_ep, srv_ep, cli_cid, srv_cid, now_ns);
        defer quic::quic_endpoint_close(cli_ep);
        defer quic::quic_endpoint_close(srv_ep);

        let cli_idx = find_ep_slot_by_cid(cli_cid);
        let srv_idx = find_ep_slot_by_cid(srv_cid);
        sub.assert_true(cli_idx >= 0 && srv_idx >= 0, "both slots active");

        let cslot .= quic::g_quic_ep_conns[cli_idx].value;
        var hdr = quic::QuicHeader {
            header_type:   quic::QuicHeaderType.OneRtt,
            packet_number: cslot.next_tx_pn_app,
            ..
        };
        assert(hdr.dcid.try_set(cslot.conn.dcid[..]));
        cslot.next_tx_pn_app += 1;
        var plain: u8[..1500] = [];
        let bad_frame: u8[2] = [0xFF, 0x00];
        assert(plain.try_append(bad_frame[..]));
        var bad_pkt: u8[..1500] = [];
        let now_us, _ = goose_core::div_rem_u64(now_ns, 1000);
        sub.assert_true(
            quic_internal::ep_seal_and_track_packet(
                cslot.conn, quic::PnSpaceId.ApplicationData, hdr, plain, true, now_us, bad_pkt,
            ),
            "sealed invalid-frame 1-RTT packet",
        );

        let _ = quic::quic_endpoint_feed_datagram(srv_ep, bad_pkt[..], "127.0.0.1", 55000, now_ns);
        let sslot .= quic::g_quic_ep_conns[srv_idx].value;
        sub.assert_true(sslot.conn.state == quic::QuicConnState.Closing, "server entered Closing");
        sub.assert_true(quic::ep_close_pending_tx(sslot.close_state), "pending_close_tx armed despite Closing transition");
        sub.assert_true(sslot.close_error != 0, "close_error populated");

        var close_pkt: u8[..1500] = [];
        var dst_ip:    u8[..64]   = [];
        var dst_port:  u16        = 0;
        let sent_close = quic::quic_endpoint_poll_transmit(srv_ep, now_ns, close_pkt, dst_ip, dst_port);
        sub.assert_true(sent_close && close_pkt.len > 0, "server emitted CONNECTION_CLOSE datagram");

        let _ = quic::quic_endpoint_feed_datagram(cli_ep, close_pkt[..], "127.0.0.1", 4433, now_ns);
        sub.assert_true(
            cslot.conn.state == quic::QuicConnState.Draining,
            "client received CONNECTION_CLOSE and entered Draining",
        );
    };
}

// #375: QuicConnState.Closed (Stateless Reset) emits ConnectionClosed and frees slot even with idle_timeout_ms == 0.
fn test_alert_375_closed_slot_cleanup_zero_idle(t: lit::T&) {
    t.run("Stateless Reset emits ConnectionClosed and schedules slot cleanup when idle_timeout_ms == 0") { sub =>
        var cli_ep = quic::QuicEndpoint { .. };
        var srv_ep = quic::QuicEndpoint { .. };
        var cli_cid: u64 = 0;
        var srv_cid: u64 = 0;
        var now_ns:  u64 = 1000000000;
        setup_scan_ep_pair(cli_ep, srv_ep, cli_cid, srv_cid, now_ns, false, 0, 0);
        defer quic::quic_endpoint_close(cli_ep);
        defer quic::quic_endpoint_close(srv_ep);

        let cli_idx = find_ep_slot_by_cid(cli_cid);
        sub.assert_true(cli_idx >= 0, "client slot active");
        let cslot .= quic::g_quic_ep_conns[cli_idx].value;
        if cslot.conn.peer_reset_tokens.len == 0 {
            let tok: u8[16] = [0xA5; 16];
            sub.assert_true(cslot.conn.peer_reset_tokens.try_push(tok), "install reset token");
        }

        var sr_pkt: u8[..64] = [];
        let sr_pad: u8[4] = [0x5A; 4];
        sub.assert_true(sr_pkt.try_push(0x40), "short header byte");
        sub.assert_true(sr_pkt.try_append(cslot.conn.scid[..]), "matching SCID prefix");
        sub.assert_true(sr_pkt.try_append(sr_pad[..]), "random padding");
        sub.assert_true(sr_pkt.try_append(cslot.conn.peer_reset_tokens[0][..]), "16-byte reset token");

        let _ = quic::quic_endpoint_feed_datagram(cli_ep, sr_pkt[..], "127.0.0.1", 4433, now_ns);
        sub.assert_true(cslot.conn.state == quic::QuicConnState.Closed, "client transitioned to Closed");

        var dummy_hs = false;
        var dummy_srv_hs = false;
        var dummy_cid:  u64 = 0;
        var closed_cnt: u32 = 0;
        drain_scan_ep_events(cli_ep, dummy_hs, dummy_srv_hs, dummy_cid, closed_cnt);
        sub.assert_eq(closed_cnt, 1 as u32, "ConnectionClosed event emitted");

        let next_dl = quic::quic_endpoint_next_timeout_ns(cli_ep);
        sub.assert_true(next_dl > now_ns, "drain cleanup deadline scheduled despite idle_timeout_ms == 0");

        quic::quic_endpoint_on_timeout(cli_ep, next_dl);
        sub.assert_eq(find_ep_slot_by_cid(cli_cid), -1, "Closed slot reclaimed on deadline");
    };
}

fn open_one_rtt_pkt_for_scan(
    rx_space:  const quic::PnSpaceState&,
    scid_len:  u8,
    pkt:       const u8[:],
    out_plain: u8[..16384]&,
) -> bool {
    var work: u8[..1500] = [];
    guard work.try_append(pkt) else { return false; }
    var hdr, ok_hdr = quic::parse_header(work[..], scid_len);
    guard ok_hdr && hdr.header_type == quic::QuicHeaderType.OneRtt else { return false; }
    let full_pn, _, ok_hp = quic_internal::unprotect_packet_header_raw(
        rx_space.cipher_suite, rx_space.hp_key[..], rx_space.largest_recv_pn, work[..], hdr,
    );
    guard ok_hp else { return false; }
    let hdr_end = hdr.header_len as i64;
    guard hdr_end < work.len else { return false; }
    return quic_internal::quic_aead_open_payload(
        rx_space, full_pn, work[..hdr_end], work[hdr_end..], out_plain,
    );
}

// #365: Empty 0-byte 0x0039 transport parameters on handshake completion must fail closed.
fn test_alert_365_empty_tp_fails_closed(t: lit::T&) {
    t.run("Client handshake completion with empty 0x0039 fails closed without Established") { sub =>
        let cli_seed: u8[32] = [0x31; 32];
        let srv_seed: u8[32] = [0x32; 32];
        var cli_spki: u8[44] = [0; 44];
        var srv_spki: u8[44] = [0; 44];
        make_scan_rpk_spki(cli_seed, cli_spki);
        make_scan_rpk_spki(srv_seed, srv_spki);

        let cli_cfg = make_scan_ep_cfg(cli_seed, cli_spki);
        var cli_ep, ok_cli = quic::quic_endpoint_open(cli_cfg);
        sub.assert_true(ok_cli, "open client endpoint");
        defer quic::quic_endpoint_close(cli_ep);

        let tls_cfg = make_scan_cli_tls_cfg(cli_seed, cli_spki, srv_spki);
        let now_ns: u64 = 1000000000;
        let cli_cid, ok_dial = quic::quic_endpoint_dial(cli_ep, "127.0.0.1", 4433, SCAN_ALPN_P2P, tls_cfg, now_ns);
        sub.assert_true(ok_dial, "dial client endpoint");

        let cli_idx = find_ep_slot_by_cid(cli_cid);
        sub.assert_true(cli_idx >= 0, "client slot active");
        sub.assert_eq(quic::quic_endpoint_peer_tp(cli_ep, cli_cid).len, 0 as i64, "peer TP starts empty");

        let eslot .= quic::g_quic_ep_endpoints[cli_ep.slot_idx].value;
        let cslot .= quic::g_quic_ep_conns[cli_idx].value;
        sub.assert_true(
            quic::apply_ep_tls_status(eslot, cslot, tls::QuicTlsStatus.WantMore, now_ns),
            "WantMore defers empty TP check",
        );
        sub.assert_true(cslot.conn.state != quic::QuicConnState.Established, "not Established during WantMore");
        sub.assert_false(cslot.peer_tp_applied, "peer_tp_applied stays false");

        sub.assert_false(
            quic::apply_ep_tls_status(eslot, cslot, tls::QuicTlsStatus.Established, now_ns),
            "Established with empty 0x0039 fails closed",
        );
        sub.assert_true(cslot.conn.state == quic::QuicConnState.Closing, "connection transitioned to Closing");
        sub.assert_eq(cslot.close_error, rfc::QUIC_ERR_TRANSPORT_PARAMETER, "TRANSPORT_PARAMETER_ERROR set");
        sub.assert_false(cslot.peer_tp_applied, "peer_tp_applied remains false");
        sub.assert_false(quic::ep_hs_is_complete_emitted(cslot.hs_phase), "HandshakeComplete never emitted");

        var cli_hs = false;
        var srv_hs = false;
        var srv_cid:    u64 = 0;
        var closed_cnt: u32 = 0;
        drain_scan_ep_events(cli_ep, cli_hs, srv_hs, srv_cid, closed_cnt);
        sub.assert_false(cli_hs, "no HandshakeComplete event");
        sub.assert_eq(closed_cnt, 1 as u32, "ConnectionClosed event emitted");
    };

    t.run("Server apply_ep_peer_tp_once with allow_deferred=false rejects empty TP") { sub =>
        let srv_seed: u8[32] = [0x33; 32];
        var srv_spki: u8[44] = [0; 44];
        make_scan_rpk_spki(srv_seed, srv_spki);
        let srv_cfg = make_scan_ep_cfg(srv_seed, srv_spki);
        var srv_ep, ok_srv = quic::quic_endpoint_open(srv_cfg);
        sub.assert_true(ok_srv, "open server endpoint");
        defer quic::quic_endpoint_close(srv_ep);

        let eslot .= quic::g_quic_ep_endpoints[srv_ep.slot_idx].value;
        var dummy_srv = quic::QuicEpConnSlot {
            active:  true,
            ep_idx:  srv_ep.slot_idx,
            ep_gen:  eslot.generation,
            conn_id: 9001,
            conn:    quic::new_server_connection("scid365"),
            ..
        };
        sub.assert_false(
            quic::apply_ep_tls_status(eslot, dummy_srv, tls::QuicTlsStatus.Ok, 1000000000),
            "server Ok status with empty 0x0039 fails closed",
        );
        sub.assert_true(dummy_srv.conn.state == quic::QuicConnState.Closing, "server conn enters Closing");
        sub.assert_eq(dummy_srv.close_error, rfc::QUIC_ERR_TRANSPORT_PARAMETER, "server sets TRANSPORT_PARAMETER_ERROR");
        sub.assert_false(dummy_srv.peer_tp_applied, "server peer_tp_applied stays false");
    };
}

fn seal_scan_mp_path1_pkt(
    cli_slot: quic::QuicEpConnSlot&,
    dcid:     const u8[:],
    plain:    const u8[:],
    out_pkt:  u8[..1500]&,
) -> bool {
    let c_p1 = quic::mp_find_path_slot(cli_slot.conn.mp, 1);
    guard c_p1 >= 0 && c_p1 < cli_slot.conn.mp.paths.len else { return false; }
    let pn = cli_slot.conn.mp.paths[c_p1].next_tx_pn;
    cli_slot.conn.mp.paths[c_p1].next_tx_pn = pn + 1;
    var hdr = quic::QuicHeader {
        header_type:   quic::QuicHeaderType.OneRtt,
        version:       rfc::QUIC_VERSION_1,
        packet_number: pn,
        ..
    };
    guard hdr.dcid.try_set(dcid) else { return false; }
    out_pkt.clear();
    return quic::seal_packet(cli_slot.conn.tx_app_space, hdr, 2, plain, out_pkt, 1);
}

// #366: Unvalidated multipath path_id > 0 must enforce 3x AA cap and reset counters on address switch.
fn test_alert_366_mp_unvalidated_path_aa_budget(t: lit::T&) {
    t.run("Unvalidated path_id > 0 enforces 3x AA cap despite validated path 0 and resets on spoofed switch") { sub =>
        var cli_ep = quic::QuicEndpoint { .. };
        var srv_ep = quic::QuicEndpoint { .. };
        var cli_cid: u64 = 0;
        var srv_cid: u64 = 0;
        var now_ns:  u64 = 1000000000;
        setup_scan_ep_pair(cli_ep, srv_ep, cli_cid, srv_cid, now_ns, true, 4, 30000, 1200);
        defer quic::quic_endpoint_close(cli_ep);
        defer quic::quic_endpoint_close(srv_ep);

        let cli_idx = find_ep_slot_by_cid(cli_cid);
        let srv_idx = find_ep_slot_by_cid(srv_cid);
        sub.assert_true(cli_idx >= 0 && srv_idx >= 0, "both slots active");
        let cli_slot .= quic::g_quic_ep_conns[cli_idx].value;
        let srv_slot .= quic::g_quic_ep_conns[srv_idx].value;
        sub.assert_true(srv_slot.conn.validated_address, "path 0 is validated");
        sub.assert_eq(quic_internal::ep_calc_remaining_aa_budget(srv_slot.conn, 1280), 1280 as u64, "path 0 full budget");

        let srv_p1_idx = quic::mp_find_path_slot(srv_slot.conn.mp, 1);
        sub.assert_true(srv_p1_idx >= 0, "server path 1 CID provisioned");
        let srv_p1 .= srv_slot.conn.mp.paths[srv_p1_idx];
        sub.assert_false(srv_p1.validated, "path 1 starts unvalidated");

        var chal_plain: u8[..32] = [];
        let chal_tok: u8[8] = [0x42; 8];
        sub.assert_true(quic::encode_path_challenge_frame(chal_tok, chal_plain), "encode PATH_CHALLENGE");
        var small_pkt: u8[..1500] = [];
        sub.assert_true(
            seal_scan_mp_path1_pkt(cli_slot, srv_p1.local_cid[..], chal_plain[..], small_pkt),
            "seal small path 1 packet",
        );
        sub.assert_true(small_pkt.len < 64, "spoofed ingress packet is small");

        sub.assert_true(
            quic::quic_endpoint_feed_datagram(srv_ep, small_pkt[..], "127.0.0.99", 9999, now_ns),
            "feed small packet on path 1",
        );
        sub.assert_false(srv_p1.validated, "path 1 still unvalidated");
        sub.assert_true(core::ct_eq_bytes(srv_p1.peer_ip[..], "127.0.0.99") && srv_p1.peer_port == 9999, "path 1 addr bound");
        sub.assert_eq(srv_p1.bytes_rx, small_pkt.len as u64, "bytes_rx tracks small packet");

        let aa_cap = 3 * (small_pkt.len as u64);
        var tx_pkt:     u8[..1500] = [];
        var tx_ip:      u8[..64]   = [];
        var tx_port:    u16        = 0;
        var spoof_pkts: u32        = 0;
        for _ in 6 {
            if !quic::quic_endpoint_poll_transmit(srv_ep, now_ns, tx_pkt, tx_ip, tx_port) { break; }
            if core::ct_eq_bytes(tx_ip[..], "127.0.0.99") {
                spoof_pkts += 1;
                sub.assert_true((tx_pkt.len as u64) <= aa_cap, "path 1 egress respects 3x AA cap");
            }
            srv_p1.needs_ack = true;
            srv_p1.has_resp = true;
            srv_p1.challenge_tx_pending = true;
        }
        sub.assert_true(spoof_pkts >= 1, "emitted response within 3x cap");
        sub.assert_true(srv_p1.bytes_tx > 0 && srv_p1.bytes_tx <= aa_cap, "total bytes_tx never exceeds 3x bytes_rx");

        // Switching to a second unvalidated source address resets bytes_rx/bytes_tx before crediting.
        var small_pkt2: u8[..1500] = [];
        sub.assert_true(
            seal_scan_mp_path1_pkt(cli_slot, srv_p1.local_cid[..], chal_plain[..], small_pkt2),
            "seal second small path 1 packet",
        );
        sub.assert_true(
            quic::quic_endpoint_feed_datagram(srv_ep, small_pkt2[..], "127.0.0.100", 9998, now_ns),
            "feed second spoofed address packet",
        );
        sub.assert_true(core::ct_eq_bytes(srv_p1.peer_ip[..], "127.0.0.100") && srv_p1.peer_port == 9998, "addr updated");
        sub.assert_eq(srv_p1.bytes_tx, 0 as u64, "bytes_tx reset on unvalidated address change");
        sub.assert_eq(srv_p1.bytes_rx, small_pkt2.len as u64, "bytes_rx reset to new packet only");

        srv_p1.validated = true;
        quic::update_ep_mp_rx_path_addr(srv_slot, 1, "127.0.0.101", 9997);
        sub.assert_true(core::ct_eq_bytes(srv_p1.peer_ip[..], "127.0.0.100"), "validated path resists spoofed overwrite");
    };

    t.run("Multipath path_id > 0 override never coalesces onto pending Handshake packet in out_pkt") { sub =>
        var cli_ep = quic::QuicEndpoint { .. };
        var srv_ep = quic::QuicEndpoint { .. };
        var cli_cid: u64 = 0;
        var srv_cid: u64 = 0;
        var now_ns:  u64 = 1000000000;
        setup_scan_ep_pair(cli_ep, srv_ep, cli_cid, srv_cid, now_ns, true, 4, 30000, 1200);
        defer quic::quic_endpoint_close(cli_ep);
        defer quic::quic_endpoint_close(srv_ep);

        let cli_idx = find_ep_slot_by_cid(cli_cid);
        let srv_idx = find_ep_slot_by_cid(srv_cid);
        sub.assert_true(cli_idx >= 0 && srv_idx >= 0, "both slots active");
        let cli_slot .= quic::g_quic_ep_conns[cli_idx].value;
        let srv_slot .= quic::g_quic_ep_conns[srv_idx].value;
        let srv_p1_idx = quic::mp_find_path_slot(srv_slot.conn.mp, 1);
        sub.assert_true(srv_p1_idx >= 0, "server path 1 CID provisioned");
        let srv_p1 .= srv_slot.conn.mp.paths[srv_p1_idx];

        var chal_plain: u8[..32] = [];
        let chal_tok: u8[8] = [0x43; 8];
        sub.assert_true(quic::encode_path_challenge_frame(chal_tok, chal_plain), "encode PATH_CHALLENGE");
        var small_pkt: u8[..1500] = [];
        sub.assert_true(
            seal_scan_mp_path1_pkt(cli_slot, srv_p1.local_cid[..], chal_plain[..], small_pkt),
            "seal small path 1 packet",
        );
        sub.assert_true(
            quic::quic_endpoint_feed_datagram(srv_ep, small_pkt[..], "127.0.0.99", 9999, now_ns),
            "feed unvalidated path 1 packet",
        );

        let hs_k:  u8[16] = [0x51; 16];
        let hs_iv: u8[12] = [0x52; 12];
        sub.assert_true(
            quic::install_keys(srv_slot.conn.tx_handshake_space, hs_k[..], hs_k[..], hs_iv[..], 0x1301),
            "arm tx_handshake_space keys",
        );
        srv_slot.tx_hs_crypto.clear();
        srv_slot.tx_hs_crypto_sent = 0;
        sub.assert_true(srv_slot.tx_hs_crypto.try_append("hs01"), "queue pending tx_hs_crypto");
        srv_slot.conn.mp.tx_path_rr = 1;

        var pkt1:      u8[..1500] = [];
        var dst_ip1:   u8[..64]   = [];
        var dst_port1: u16        = 0;
        sub.assert_true(
            quic::quic_endpoint_poll_transmit(srv_ep, now_ns, pkt1, dst_ip1, dst_port1),
            "emit pending Handshake packet",
        );
        sub.assert_true((pkt1[0] & 0x80) != 0, "first datagram is long-header Handshake");
        sub.assert_true(
            core::ct_eq_bytes(dst_ip1[..], "127.0.0.1") && dst_port1 == 55000,
            "Handshake packet routed to validated peer_ip (not unvalidated path 1)",
        );
        sub.assert_eq(srv_p1.bytes_tx, 0 as u64, "unvalidated path 1 bytes_tx remains 0");

        var pkt2:      u8[..1500] = [];
        var dst_ip2:   u8[..64]   = [];
        var dst_port2: u16        = 0;
        sub.assert_true(
            quic::quic_endpoint_poll_transmit(srv_ep, now_ns, pkt2, dst_ip2, dst_port2),
            "emit isolated path 1 response on second poll",
        );
        sub.assert_true(
            core::ct_eq_bytes(dst_ip2[..], "127.0.0.99") && dst_port2 == 9999,
            "path 1 packet routed to unvalidated path 1 addr",
        );
        sub.assert_true(
            srv_p1.bytes_tx > 0 && srv_p1.bytes_tx <= 3 * (small_pkt.len as u64),
            "path 1 bytes_tx tracked within 3x AA cap",
        );
    };
}

// #367: Probe packet routed to unvalidated probing_path.remote_addr must carry only probing frames.
fn test_alert_367_probe_packet_no_app_piggyback(t: lit::T&) {
    t.run("Probing packet to probing_path.remote_addr excludes STREAM, RESET_STREAM, and DATAGRAM") { sub =>
        var cli_ep = quic::QuicEndpoint { .. };
        var srv_ep = quic::QuicEndpoint { .. };
        var cli_cid: u64 = 0;
        var srv_cid: u64 = 0;
        var now_ns:  u64 = 1000000000;
        setup_scan_ep_pair(cli_ep, srv_ep, cli_cid, srv_cid, now_ns, false, 0, 30000, 1200);
        defer quic::quic_endpoint_close(cli_ep);
        defer quic::quic_endpoint_close(srv_ep);

        let cli_idx = find_ep_slot_by_cid(cli_cid);
        let srv_idx = find_ep_slot_by_cid(srv_cid);
        sub.assert_true(cli_idx >= 0 && srv_idx >= 0, "both slots active");
        let cslot .= quic::g_quic_ep_conns[cli_idx].value;
        let sslot .= quic::g_quic_ep_conns[srv_idx].value;

        let s0, ok_s0 = quic::quic_endpoint_open_bidi_stream(cli_ep, cli_cid);
        let s1, ok_s1 = quic::quic_endpoint_open_bidi_stream(cli_ep, cli_cid);
        sub.assert_true(ok_s0 && ok_s1, "open two streams");
        let nw, ok_w = quic::quic_endpoint_stream_write(cli_ep, cli_cid, s0, "probe-no-stream", true);
        sub.assert_true(ok_w && nw == 15, "queue STREAM data");

        let s1_slot = quic_internal::ep_stream_find_or_alloc(quic::g_quic_ep_streams, cli_idx, cli_cid, s1, true);
        sub.assert_true(s1_slot >= 0, "alloc s1 tx slot");
        quic::g_quic_ep_streams.slots[s1_slot].tx.tx_reset_queued = true;
        quic::g_quic_ep_streams.slots[s1_slot].tx.tx_reset_error = 7;

        sub.assert_true(quic::quic_endpoint_send_datagram(cli_ep, cli_cid, "probe-no-dgram"), "queue DATAGRAM");
        sub.assert_true(quic::quic_endpoint_probe_path(cli_ep, cli_cid, "127.0.0.55", 7777), "start probing path");

        var pkt1:      u8[..1500] = [];
        var dst_ip1:   u8[..64]   = [];
        var dst_port1: u16        = 0;
        sub.assert_true(
            quic::quic_endpoint_poll_transmit(cli_ep, now_ns, pkt1, dst_ip1, dst_port1),
            "emit probe datagram",
        );
        sub.assert_true(
            core::ct_eq_bytes(dst_ip1[..], "127.0.0.55") && dst_port1 == 7777,
            "probe routed to probing_path.remote_addr",
        );
        sub.assert_true(pkt1.len < 64, "probe datagram is minimal");
        sub.assert_false(cslot.path_probe_state == quic::QuicEpPathProbeState.OverrideProbing, "tx_override_probing cleared after poll");

        var plain1: u8[..16384] = [];
        sub.assert_true(
            open_one_rtt_pkt_for_scan(sslot.conn.app_space, sslot.conn.scid.len as u8, pkt1[..], plain1),
            "decrypt probe packet",
        );
        var f_idx:         i64 = 0;
        var chall_cnt:     u32 = 0;
        var non_probe_cnt: u32 = 0;
        while f_idx < plain1.len {
            let f, ok_f = quic::decode_frame_cursor(plain1[..], f_idx);
            sub.assert_true(ok_f, "decode probe frame");
            guard ok_f else { break; }
            if f.frame_type == quic::QuicFrameType.PathChallenge {
                chall_cnt += 1;
            } else if f.frame_type != quic::QuicFrameType.Padding {
                non_probe_cnt += 1;
            }
        }
        sub.assert_eq(chall_cnt, 1 as u32, "probe carries exactly 1 PATH_CHALLENGE");
        sub.assert_eq(non_probe_cnt, 0 as u32, "probe carries zero STREAM/RESET_STREAM/DATAGRAM frames");

        var pkt2:      u8[..1500] = [];
        var dst_ip2:   u8[..64]   = [];
        var dst_port2: u16        = 0;
        var app_pkts:  u32        = 0;
        for _ in 8 {
            if !quic::quic_endpoint_poll_transmit(cli_ep, now_ns, pkt2, dst_ip2, dst_port2) { break; }
            sub.assert_true(
                core::ct_eq_bytes(dst_ip2[..], "127.0.0.1") && dst_port2 == 4433,
                "queued app data routed to validated path only",
            );
            sub.assert_true(quic::quic_endpoint_feed_datagram(srv_ep, pkt2[..], "127.0.0.1", 55000, now_ns), "srv rx app");
            app_pkts += 1;
        }
        sub.assert_true(app_pkts >= 1, "app frames emitted on validated path");

        var sbuf: u8[>..] = [];
        var sfin = false;
        let nr = quic::quic_endpoint_stream_read(srv_ep, srv_cid, s0, sbuf, sfin);
        sub.assert_true(nr == 15 && sfin && core::ct_eq_bytes(sbuf[..], "probe-no-stream"), "STREAM delivered");

        var ev = quic::QuicEndpointEvent { .. };
        var saw_reset = false;
        var saw_dgram = false;
        while quic::quic_endpoint_poll_event(srv_ep, ev) {
            if ev.kind == quic::QuicEndpointEventKind.StreamReset && ev.stream_id == s1 { saw_reset = true; }
            if ev.kind == quic::QuicEndpointEventKind.DatagramReceived && core::ct_eq_bytes(ev.data[..], "probe-no-dgram") {
                saw_dgram = true;
            }
        }
        sub.assert_true(saw_reset && saw_dgram, "RESET_STREAM and DATAGRAM delivered on validated path");
    };

    t.run("Pending Handshake packet routes to validated peer_ip before isolated probing packet") { sub =>
        var cli_ep = quic::QuicEndpoint { .. };
        var srv_ep = quic::QuicEndpoint { .. };
        var cli_cid: u64 = 0;
        var srv_cid: u64 = 0;
        var now_ns:  u64 = 1000000000;
        setup_scan_ep_pair(cli_ep, srv_ep, cli_cid, srv_cid, now_ns, false, 0, 30000, 1200);
        defer quic::quic_endpoint_close(cli_ep);
        defer quic::quic_endpoint_close(srv_ep);

        let cli_idx = find_ep_slot_by_cid(cli_cid);
        let srv_idx = find_ep_slot_by_cid(srv_cid);
        sub.assert_true(cli_idx >= 0 && srv_idx >= 0, "both slots active");
        let cslot .= quic::g_quic_ep_conns[cli_idx].value;
        let sslot .= quic::g_quic_ep_conns[srv_idx].value;

        let hs_k:  u8[16] = [0x61; 16];
        let hs_iv: u8[12] = [0x62; 12];
        sub.assert_true(
            quic::install_keys(cslot.conn.tx_handshake_space, hs_k[..], hs_k[..], hs_iv[..], 0x1301),
            "arm tx_handshake_space keys",
        );
        cslot.tx_hs_crypto.clear();
        cslot.tx_hs_crypto_sent = 0;
        sub.assert_true(cslot.tx_hs_crypto.try_append("hs-pending"), "queue pending tx_hs_crypto");
        cslot.ack_pending_mask |= quic::QUIC_EP_ACK_PENDING_HS;
        sub.assert_true(quic::quic_endpoint_probe_path(cli_ep, cli_cid, "127.0.0.55", 7777), "start probing path");

        var pkt1:      u8[..1500] = [];
        var dst_ip1:   u8[..64]   = [];
        var dst_port1: u16        = 0;
        sub.assert_true(
            quic::quic_endpoint_poll_transmit(cli_ep, now_ns, pkt1, dst_ip1, dst_port1),
            "emit Handshake packet first",
        );
        sub.assert_true((pkt1[0] & 0x80) != 0, "first datagram is long-header Handshake");
        sub.assert_true(
            core::ct_eq_bytes(dst_ip1[..], "127.0.0.1") && dst_port1 == 4433,
            "Handshake packet routed to validated peer_ip/port",
        );
        sub.assert_true(cslot.path_probe_state == quic::QuicEpPathProbeState.ChallengeProbing, "probe stays deferred");

        var pkt2:      u8[..1500] = [];
        var dst_ip2:   u8[..64]   = [];
        var dst_port2: u16        = 0;
        sub.assert_true(
            quic::quic_endpoint_poll_transmit(cli_ep, now_ns, pkt2, dst_ip2, dst_port2),
            "emit isolated probe on next poll",
        );
        sub.assert_true(
            core::ct_eq_bytes(dst_ip2[..], "127.0.0.55") && dst_port2 == 7777,
            "isolated probe routed to probing_path.remote_addr",
        );
        var plain2: u8[..16384] = [];
        sub.assert_true(
            open_one_rtt_pkt_for_scan(sslot.conn.app_space, sslot.conn.scid.len as u8, pkt2[..], plain2),
            "decrypt isolated probe packet",
        );
        var f_idx: i64 = 0;
        let f, ok_f = quic::decode_frame_cursor(plain2[..], f_idx);
        sub.assert_true(ok_f && f.frame_type == quic::QuicFrameType.PathChallenge, "carries PATH_CHALLENGE");
    };
}

// #371: 33+ sparse PATH_ABANDON >= 100 must not falsely abandon [64..100) or emit PATHS_BLOCKED.
fn test_alert_371_mp_sparse_abandon_no_false_floor(t: lit::T&) {
    t.run("40 sparse PATH_ABANDON >= 100 preserve [64..100) and find_next_open_path_id returns 64") { sub =>
        var conn = quic::new_server_connection([0x71; 8]);
        conn.state = quic::QuicConnState.Established;
        conn.mp.negotiated = true;
        conn.mp.local_max_path_id = 300;
        conn.mp.remote_max_path_id = 300;
        conn.mp.effective_max_path_id = 300;

        var wire: u8[..256] = [];
        for k in 32 {
            wire.clear();
            let pid = 100 + (k as u64) * 2;
            sub.assert_true(quic::encode_path_abandon_frame(pid, 0, wire), "encode sparse PATH_ABANDON");
            let res = quic::process_payload(conn, wire[..], quic::QuicHeaderType.OneRtt, 1000);
            sub.assert_true(res.handled, "sparse PATH_ABANDON accepted within 32-interval cap");
        }
        sub.assert_false(conn.mp.has_abandoned_floor, "abandoned_floor not falsely promoted");
        for pid_i in 64..100 {
            sub.assert_false(quic::mp_is_path_abandoned(conn.mp, pid_i as u64), "unallocated [64..100) not abandoned");
        }
        for k in 32 {
            sub.assert_true(
                quic::mp_is_path_abandoned(conn.mp, 100 + (k as u64) * 2),
                "all 32 sparse abandoned IDs retained",
            );
        }
        sub.assert_true(quic::mp_ensure_path_slot(conn.mp, 64) >= 0, "path 64 slot still allocatable");
        sub.assert_true(quic::mp_ensure_path_slot(conn.mp, 99) >= 0, "path 99 slot still allocatable");

        for b in 1..64 {
            sub.assert_true(quic::mp_mark_path_abandoned(conn.mp, b as u64), "low mask bit marked abandoned");
        }
        sub.assert_eq(quic::mp_find_next_open_path_id(conn.mp), 64 as u64, "next open path ID is 64, not > 100");

        for pid_i in 64..100 {
            sub.assert_true(quic::mp_mark_path_abandoned(conn.mp, pid_i as u64), "contiguous range merged");
        }
        sub.assert_true(conn.mp.has_abandoned_floor, "contiguous sweep sets abandoned_floor");
        sub.assert_eq(conn.mp.abandoned_floor, 100 as u64, "contiguous sweep merges 100 into floor");
        sub.assert_false(quic::mp_is_path_abandoned(conn.mp, 101), "gap 101 stays open");
        sub.assert_true(quic::mp_is_path_abandoned(conn.mp, 102), "102 stays abandoned");
    };

    t.run("33rd sparse non-contiguous PATH_ABANDON fails closed without silent drop") { sub =>
        var conn = quic::new_server_connection([0x77; 8]);
        conn.state = quic::QuicConnState.Established;
        conn.mp.negotiated = true;
        conn.mp.local_max_path_id = 300;
        conn.mp.remote_max_path_id = 300;
        conn.mp.effective_max_path_id = 300;

        var wire: u8[..256] = [];
        for k in 32 {
            wire.clear();
            let pid = 100 + (k as u64) * 2;
            sub.assert_true(quic::encode_path_abandon_frame(pid, 0, wire), "encode sparse PATH_ABANDON");
            let res = quic::process_payload(conn, wire[..], quic::QuicHeaderType.OneRtt, 1000);
            sub.assert_true(res.handled, "first 32 sparse intervals accepted");
        }
        sub.assert_false(quic::mp_mark_path_abandoned(conn.mp, 166), "overflow mp_mark_path_abandoned returns false");
        wire.clear();
        sub.assert_true(quic::encode_path_abandon_frame(164, 0, wire), "encode 33rd sparse PATH_ABANDON");
        let ovf_res = quic::process_payload(conn, wire[..], quic::QuicHeaderType.OneRtt, 1000);
        sub.assert_false(ovf_res.handled, "33rd sparse PATH_ABANDON rejected");
        sub.assert_eq(conn.state, quic::QuicConnState.Closed, "connection closed fail-closed on range overflow");
    };

    t.run("quic_endpoint_open_path requests path 64 CIDs without falsely setting paths_blocked_tx_pending") { sub =>
        var cli_ep = quic::QuicEndpoint { .. };
        var srv_ep = quic::QuicEndpoint { .. };
        var cli_cid: u64 = 0;
        var srv_cid: u64 = 0;
        var now_ns:  u64 = 1000000000;
        // Round 2 #790: quic_endpoint_open rejects initial_max_path_id > 63 to protect the 32-slot abandoned_ranges table.
        let cli_seed_r: u8[32] = [0x11; 32];
        var cli_spki_r: u8[44] = [0; 44];
        make_scan_rpk_spki(cli_seed_r, cli_spki_r);
        let over_cfg = make_scan_ep_cfg(cli_seed_r, cli_spki_r, true, 180);
        let _, ok_over = quic::quic_endpoint_open(over_cfg);
        sub.assert_false(ok_over, "quic_endpoint_open rejects initial_max_path_id > 63 (#790)");

        setup_scan_ep_pair(cli_ep, srv_ep, cli_cid, srv_cid, now_ns, true, 63);
        defer quic::quic_endpoint_close(cli_ep);
        defer quic::quic_endpoint_close(srv_ep);

        let cli_idx = find_ep_slot_by_cid(cli_cid);
        sub.assert_true(cli_idx >= 0, "client slot active");
        let cslot .= quic::g_quic_ep_conns[cli_idx].value;
        cslot.conn.mp.local_max_path_id = 180;
        cslot.conn.mp.remote_max_path_id = 180;
        cslot.conn.mp.effective_max_path_id = 180;
        for b in 1..64 {
            sub.assert_true(quic::mp_mark_path_abandoned(cslot.conn.mp, b as u64), "low path marked abandoned");
        }
        for i in cslot.conn.mp.paths.len {
            if cslot.conn.mp.paths[i].path_id > 0 && cslot.conn.mp.paths[i].path_id < 64 {
                cslot.conn.mp.paths[i].local_abandoned = true;
            }
        }
        for k in 32 {
            sub.assert_true(
                quic::mp_mark_path_abandoned(cslot.conn.mp, 100 + (k as u64) * 2),
                "sparse abandoned interval recorded",
            );
        }
        sub.assert_false(
            quic::mp_mark_path_abandoned(cslot.conn.mp, 166),
            "33rd sparse interval fails closed instead of silent drop",
        );
        let _, ok_open = quic::quic_endpoint_open_path(cli_ep, cli_cid, "127.0.0.10", 6001);
        sub.assert_false(ok_open, "open_path returns false while waiting for path 64 CIDs");
        sub.assert_false(cslot.conn.mp.paths_blocked_tx_pending, "PATHS_BLOCKED not falsely armed");
        let p64 = quic::mp_find_path_slot(cslot.conn.mp, 64);
        sub.assert_true(p64 >= 0 && cslot.conn.mp.paths[p64].cids_blocked_tx_pending, "PATH_CIDS_BLOCKED armed for 64");
    };
}

fn scan_der_append_tlv<B>(out: B&, tag: u8, body: const u8[:]) {
    assert(out.try_push(tag));
    if body.len < 128 {
        assert(out.try_push(body.len as u8));
    } else if body.len < 256 {
        assert(out.try_push(0x81) && out.try_push(body.len as u8));
    } else {
        assert(
            out.try_push(0x82) &&
            out.try_push(((body.len >> 8) & 0xFF) as u8) &&
            out.try_push((body.len & 0xFF) as u8),
        );
    }
    assert(out.try_append(body));
}

fn scan_append_pem(label: const u8[:], der: const u8[:], out: u8[>..]&) {
    out.append("-----BEGIN ");
    out.append(label);
    out.append("-----\n");
    var b64: u8[>..] = [];
    core::base64_encode(der, b64);
    var pos: i64 = 0;
    while pos < b64.len {
        let end = min(pos + 64, b64.len);
        out.append(b64[pos..end]);
        out.push('\n');
        pos = end;
    }
    out.append("-----END ");
    out.append(label);
    out.append("-----\n");
}

fn make_scan_srv_p256_creds(
    priv_key:     const u8[32]&,
    cn:           const u8[:],
    out_cert_pem: u8[>..]&,
    out_key_pem:  u8[>..]&,
) {
    out_cert_pem.clear();
    out_key_pem.clear();
    let pub65 = core::ecdsa_p256_public_key(priv_key);

    var atv_b: u8[..128] = [];
    scan_der_append_tlv(atv_b, rfc::ASN1_TAG_OID, rfc::OID_COMMON_NAME[..]);
    scan_der_append_tlv(atv_b, rfc::ASN1_TAG_UTF8_STRING, cn);
    var atv: u8[..140] = [];
    scan_der_append_tlv(atv, rfc::ASN1_TAG_SEQUENCE, atv_b[..]);
    var dn: u8[..156] = [];
    scan_der_append_tlv(dn, rfc::ASN1_TAG_SET, atv[..]);
    var dn_seq: u8[..164] = [];
    scan_der_append_tlv(dn_seq, rfc::ASN1_TAG_SEQUENCE, dn[..]);

    var ecdsa_alg: u8[..16] = [];
    scan_der_append_tlv(ecdsa_alg, rfc::ASN1_TAG_OID, rfc::OID_SIG_ECDSA_SHA256[..]);
    var val_b: u8[..64] = [];
    scan_der_append_tlv(val_b, rfc::ASN1_TAG_UTC_TIME, "240101000000Z");
    scan_der_append_tlv(val_b, rfc::ASN1_TAG_UTC_TIME, "351231235959Z");
    var spki_alg: u8[..32] = [];
    scan_der_append_tlv(spki_alg, rfc::ASN1_TAG_OID, rfc::OID_EC_PUBLIC_KEY[..]);
    scan_der_append_tlv(spki_alg, rfc::ASN1_TAG_OID, rfc::OID_SECP256R1[..]);
    var spki_b: u8[..120] = [];
    scan_der_append_tlv(spki_b, rfc::ASN1_TAG_SEQUENCE, spki_alg[..]);
    var pk_bits: u8[66] = [0; 66];
    for i in 65 { pk_bits[i + 1] = pub65[i]; }
    scan_der_append_tlv(spki_b, rfc::ASN1_TAG_BIT_STRING, pk_bits[..]);

    var tbs_b: u8[..2048] = [];
    let ver_v3: u8[3] = [0x02, 0x01, 0x02];
    let ser:    u8[2] = [0x01, 0x19];
    scan_der_append_tlv(tbs_b, 0xA0, ver_v3[..]);
    scan_der_append_tlv(tbs_b, rfc::ASN1_TAG_INTEGER, ser[..]);
    scan_der_append_tlv(tbs_b, rfc::ASN1_TAG_SEQUENCE, ecdsa_alg[..]);
    assert(tbs_b.try_append(dn_seq[..]));
    scan_der_append_tlv(tbs_b, rfc::ASN1_TAG_SEQUENCE, val_b[..]);
    assert(tbs_b.try_append(dn_seq[..]));
    scan_der_append_tlv(tbs_b, rfc::ASN1_TAG_SEQUENCE, spki_b[..]);

    var tbs_der: u8[..2100] = [];
    scan_der_append_tlv(tbs_der, rfc::ASN1_TAG_SEQUENCE, tbs_b[..]);
    let raw_sig = core::ecdsa_p256_sign(priv_key, tbs_der[..]);
    var der_sig: u8[..72] = [];
    assert(core::ecdsa_p256_encode_der_sig(raw_sig, der_sig));
    var sig_bits: u8[..80] = [];
    assert(sig_bits.try_push(0x00) && sig_bits.try_append(der_sig[..]));
    var cert_b: u8[..2300] = [];
    assert(cert_b.try_append(tbs_der[..]));
    scan_der_append_tlv(cert_b, rfc::ASN1_TAG_SEQUENCE, ecdsa_alg[..]);
    scan_der_append_tlv(cert_b, rfc::ASN1_TAG_BIT_STRING, sig_bits[..]);
    var cert_der: u8[..2400] = [];
    scan_der_append_tlv(cert_der, rfc::ASN1_TAG_SEQUENCE, cert_b[..]);
    scan_append_pem("CERTIFICATE", cert_der[..], out_cert_pem);

    var ec_b: u8[..128] = [];
    assert(ec_b.try_append("\x02\x01\x01\x04\x20") && ec_b.try_append(priv_key[..]));
    assert(ec_b.try_append("\xA1\x44\x03\x42\x00") && ec_b.try_append(pub65[..]));
    var ec_seq: u8[..160] = [];
    scan_der_append_tlv(ec_seq, rfc::ASN1_TAG_SEQUENCE, ec_b[..]);
    var pki_b: u8[..256] = [];
    let zero_v: u8[1] = [0x00];
    scan_der_append_tlv(pki_b, rfc::ASN1_TAG_INTEGER, zero_v[..]);
    scan_der_append_tlv(pki_b, rfc::ASN1_TAG_SEQUENCE, spki_alg[..]);
    scan_der_append_tlv(pki_b, rfc::ASN1_TAG_OCTET_STRING, ec_seq[..]);
    var pkcs8_der: u8[..300] = [];
    scan_der_append_tlv(pkcs8_der, rfc::ASN1_TAG_SEQUENCE, pki_b[..]);
    scan_append_pem("PRIVATE KEY", pkcs8_der[..], out_key_pem);
}

fn find_srv_slot_by_cid(conn_id: u64) -> i64 {
    for i in quic::g_quic_srv_conns.len {
        let c .= quic::g_quic_srv_conns[i].value;
        if c.active && c.conn_id == conn_id {
            return i;
        }
    }
    return -1;
}

fn make_scan_srv_cli_tls_cfg() -> tls::ClientHandshakeConfig {
    var cfg = tls::ClientHandshakeConfig {
        insecure_skip_verify: true,
        sni_mode:             tls::TlsSniMode.SendIfValid,
        verify_mode:          tls::QuicClientVerifyMode.InsecureSkipVerify,
        ..
    };
    assert(cfg.server_name.try_set("scan.example.test"));
    return cfg;
}

fn pump_cli_srv_handshake_round(
    cli_ep:          quic::QuicEndpoint&,
    srv_ep:          quic::QuicServerEndpoint&,
    cert_pem:        const u8[:],
    key_pem:         const u8[:],
    now_ns:          u64,
    cli_hs:          bool&,
    srv_hs:          bool&,
    srv_cid:         u64&,
    stop_before_fin: bool,
) -> bool {
    var moved = false;
    var pkt:      u8[..1500] = [];
    var dst_ip:   u8[..64]   = [];
    var dst_port: u16        = 0;
    if !stop_before_fin || srv_cid == 0 {
        while quic::quic_endpoint_poll_transmit(cli_ep, now_ns, pkt, dst_ip, dst_port) {
            let _ = quic::quic_server_feed_datagram(srv_ep, pkt[..], "127.0.0.1", 55000, now_ns);
            moved = true;
        }
    }
    var srv_ev = quic::QuicServerEvent { .. };
    while quic::quic_server_poll_event(srv_ep, srv_ev) {
        if srv_ev.kind == quic::QuicServerEventKind.NeedSniCredentials {
            srv_cid = srv_ev.conn_id;
            assert(quic::quic_server_set_credentials_pem(srv_ep, srv_cid, cert_pem, key_pem));
        } else if srv_ev.kind == quic::QuicServerEventKind.HandshakeComplete {
            srv_hs = true;
        }
    }
    while quic::quic_server_poll_transmit(srv_ep, now_ns, pkt, dst_ip, dst_port) {
        let _ = quic::quic_endpoint_feed_datagram(cli_ep, pkt[..], "127.0.0.1", 4433, now_ns);
        moved = true;
    }
    var dummy_srv_hs = false;
    var dummy_cid:  u64 = 0;
    var closed_cnt: u32 = 0;
    drain_scan_ep_events(cli_ep, cli_hs, dummy_srv_hs, dummy_cid, closed_cnt);
    assert(closed_cnt == 0);
    return moved;
}

// #452: QPACK encoder partial trailing byte must still replay blocked streams satisfied by prior instructions.
fn test_alert_452_qpack_partial_trailing_replays_blocked(t: lit::T&) {
    t.run("Partial trailing QPACK encoder byte replays previously unblocked streams") { sub =>
        var sess = http3::h3_edge_open();
        defer http3::h3_edge_close(sess);

        // Client control uni stream 2 (type 0x00 + empty SETTINGS frame) & QPACK encoder stream 6 (type 0x02).
        let ctrl_init: u8[3] = [rfc::H3_STREAM_CONTROL as u8, rfc::H3_FRAME_SETTINGS as u8, 0x00];
        let qenc_init: u8[1] = [rfc::H3_STREAM_QPACK_ENCODER as u8];
        sub.assert_true(http3::h3_edge_feed_uni_stream(sess, 2, ctrl_init[..], false), "feed ctrl stream");
        sub.assert_true(http3::h3_edge_feed_uni_stream(sess, 6, qenc_init[..], false), "feed qpack enc preamble");

        // Build a request with a dynamic header entry via Connection QPACK encoder.
        let h3_settings = rfc::H3Settings { .. };
        var cli_conn = http3::new_client_connection(h3_settings);
        sub.assert_true(http3::activate_qpack_dynamic_table(cli_conn, 256), "activate dynamic table");
        let st_id, ok_st = http3::open_request_stream(cli_conn);
        sub.assert_true(ok_st && st_id == 0, "open client bidi stream 0");

        var req_frame: u8[..4096] = [];
        let empty_hdrs = http::HeaderMap { .. };
        sub.assert_true(
            http3::send_request_headers(
                cli_conn, st_id, "GET", "https", "example.com", "/dyn-replay", empty_hdrs, true, req_frame,
            ),
            "encode request HEADERS referencing dynamic entry",
        );
        sub.assert_true(cli_conn.encoder_stream_buf.len > 0, "encoder stream carries capacity + insert");

        // Feed HEADERS before encoder stream arrives -> stream 0 must block with no RequestHead event yet.
        sub.assert_true(http3::h3_edge_feed_bidi_stream(sess, 0, req_frame[..], true), "feed blocked HEADERS");
        var ev = http3::H3EdgeEvent { .. };
        sub.assert_false(http3::h3_edge_poll_event(sess, ev), "blocked stream emits no RequestHead yet");

        // Append 1 trailing partial byte of a next instruction (0x40 = Insert With Literal Name prefix).
        var enc_with_partial: u8[..4224] = [];
        sub.assert_true(enc_with_partial.try_set(cli_conn.encoder_stream_buf[..]), "copy encoder stream");
        sub.assert_true(enc_with_partial.try_push(0x40 as u8), "append trailing incomplete opcode");

        sub.assert_true(
            http3::h3_edge_feed_uni_stream(sess, 6, enc_with_partial[..], false),
            "feed complete QPACK instructions + partial trailing byte",
        );
        sub.assert_true(http3::h3_edge_poll_event(sess, ev), "unblocked stream emitted RequestHead");
        sub.assert_eq(ev.kind, http3::H3EdgeEventKind.RequestHead, "event is RequestHead");
        sub.assert_eq(ev.stream_id, 0 as u64, "unblocked stream_id == 0");
        sub.assert_true(ev.end_stream, "end_stream preserved on replay");
    };
}

// #462: CONNECTION_CLOSE must abort remaining frames in the same 1-RTT packet on QuicEndpoint.
fn test_alert_462_ep_close_stops_trailing_frames(t: lit::T&) {
    t.run("QuicEndpoint stops parsing packet frames after CONNECTION_CLOSE") { sub =>
        var cli_ep = quic::QuicEndpoint { .. };
        var srv_ep = quic::QuicEndpoint { .. };
        defer quic::quic_endpoint_close(cli_ep);
        defer quic::quic_endpoint_close(srv_ep);
        var cli_cid: u64 = 0;
        var srv_cid: u64 = 0;
        var now_ns:  u64 = 1000000000;
        setup_scan_ep_pair(cli_ep, srv_ep, cli_cid, srv_cid, now_ns, false, 0, 30000, 1200);

        let cli_idx = find_ep_slot_by_cid(cli_cid);
        sub.assert_true(cli_idx >= 0, "valid client conn slot");
        var dummy_hs = false;
        var dummy_srv_hs = false;
        var dummy_cid:  u64 = 0;
        var closed_cnt: u32 = 0;
        drain_scan_ep_events(cli_ep, dummy_hs, dummy_srv_hs, dummy_cid, closed_cnt);

        var plain: u8[..256] = [];
        sub.assert_true(quic::encode_connection_close_frame(0, 0, "bye", plain, false), "encode CLOSE");
        sub.assert_true(quic::encode_datagram_frame("EVIL_AFTER_CLOSE", plain, true), "encode trailing DGRAM");

        quic::handle_ep_decrypted_plain_frames(
            quic::g_quic_ep_endpoints[cli_ep.slot_idx].value,
            quic::g_quic_ep_conns[cli_idx].value,
            cli_idx,
            quic::QuicHeaderType.OneRtt,
            plain[..],
            now_ns,
            "",
        );

        var saw_dgram = false;
        var ev = quic::QuicEndpointEvent { .. };
        while quic::quic_endpoint_poll_event(cli_ep, ev) {
            if ev.kind == quic::QuicEndpointEventKind.DatagramReceived {
                saw_dgram = true;
            }
        }
        sub.assert_false(saw_dgram, "trailing DATAGRAM suppressed after CONNECTION_CLOSE");
    };
}

// #463: CONNECTION_CLOSE must abort remaining frames in the same 1-RTT packet on QuicServerEndpoint.
fn test_alert_463_srv_close_stops_trailing_frames(t: lit::T&) {
    t.run("QuicServerEndpoint stops parsing packet frames after CONNECTION_CLOSE") { sub =>
        var cli_ep = quic::QuicEndpoint { .. };
        var srv_ep = quic::QuicServerEndpoint { .. };
        defer quic::quic_endpoint_close(cli_ep);
        defer quic::quic_server_close(srv_ep);
        var cli_cid: u64 = 0;
        var srv_cid: u64 = 0;
        var now_ns:  u64 = 1000000000;
        setup_scan_srv_pair(cli_ep, srv_ep, cli_cid, srv_cid, now_ns, 30000);

        let srv_idx = find_srv_slot_by_cid(srv_cid);
        sub.assert_true(srv_idx >= 0, "valid server conn slot");
        var drain_ev = quic::QuicServerEvent { .. };
        while quic::quic_server_poll_event(srv_ep, drain_ev) {}

        var plain: u8[..256] = [];
        sub.assert_true(quic::encode_connection_close_frame(0, 0, "bye", plain, false), "encode CLOSE");
        let sflags = quic::QuicStreamFlags { with_len: true, fin: true, .. };
        sub.assert_true(quic::encode_stream_frame(0, 0, "EVIL_STREAM", plain, sflags), "encode trailing STREAM");

        var non_probing = false;
        quic::handle_decrypted_plain_frames(
            quic::g_quic_srv_endpoints[srv_ep.slot_idx].value,
            quic::g_quic_srv_conns[srv_idx].value,
            srv_idx,
            quic::QuicHeaderType.OneRtt,
            plain[..],
            now_ns,
            "",
            "",
            0,
            non_probing,
        );

        var saw_stream = false;
        var ev = quic::QuicServerEvent { .. };
        while quic::quic_server_poll_event(srv_ep, ev) {
            if ev.kind == quic::QuicServerEventKind.StreamReadable {
                saw_stream = true;
            }
        }
        sub.assert_false(saw_stream, "trailing STREAM suppressed after CONNECTION_CLOSE");
    };
}

fn setup_scan_srv_pair(
    cli_ep:          quic::QuicEndpoint&,
    srv_ep:          quic::QuicServerEndpoint&,
    cli_cid:         u64&,
    srv_cid:         u64&,
    now_ns:          u64&,
    idle_timeout_ms: u64 = 30000,
) {
    let cli_seed: u8[32] = [0x41; 32];
    var cli_spki: u8[44] = [0; 44];
    make_scan_rpk_spki(cli_seed, cli_spki);
    let cli_cfg = make_scan_ep_cfg(cli_seed, cli_spki, false, 0, idle_timeout_ms);
    var ok_cli = false;
    cli_ep, ok_cli = quic::quic_endpoint_open(cli_cfg);
    assert(ok_cli);
    srv_ep = quic::quic_server_open(SCAN_ALPN_P2P, 16, idle_timeout_ms);
    assert(srv_ep.slot_idx >= 0);

    var cert_pem: u8[>..] = [];
    var key_pem:  u8[>..] = [];
    let srv_priv: u8[32] = [0x42; 32];
    make_scan_srv_p256_creds(srv_priv, "scan.example.test", cert_pem, key_pem);

    let cli_tls_cfg = make_scan_srv_cli_tls_cfg();
    var ok_dial = false;
    cli_cid, ok_dial = quic::quic_endpoint_dial(
        cli_ep, "127.0.0.1", 4433, SCAN_ALPN_P2P, cli_tls_cfg, now_ns,
    );
    assert(ok_dial);

    var cli_hs = false;
    var srv_hs = false;
    srv_cid = 0;
    for _ in 32 {
        let moved = pump_cli_srv_handshake_round(
            cli_ep, srv_ep, cert_pem[..], key_pem[..], now_ns, cli_hs, srv_hs, srv_cid, false,
        );
        now_ns += 1000000;
        if !moved && cli_hs && srv_hs { break; }
    }
    assert(cli_hs && srv_hs && srv_cid != 0);
}

fn make_scan_empty_tp_initial(out_pkt: u8[..1500]&) -> bool {
    let odcid: u8[8] = [0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8];
    let scid:  u8[4] = [0x41, 0x42, 0x43, 0x44];
    var conn = quic::new_client_connection(odcid[..], scid[..]);
    guard quic::install_initial_keys(conn, odcid[..]) else { return false; }

    var tls_cli = tls::quic_tls_client_open("tp.example.test", SCAN_ALPN_P2P, "", "");
    defer tls::quic_tls_client_close(tls_cli);
    guard tls::quic_tls_client_start(tls_cli) == tls::QuicTlsStatus.Ok else { return false; }

    var ch_bytes: u8[>..] = [];
    guard tls::quic_tls_client_drain_crypto(tls_cli, tls::QuicTlsLevel.Initial, ch_bytes) > 0 else {
        return false;
    }
    var plain: u8[..1500] = [];
    guard quic::encode_crypto_frame(0, ch_bytes[..], plain) else { return false; }
    let min_plain: i64 = 1162;
    if plain.len < min_plain {
        guard quic::encode_padding_frame(plain, (min_plain - plain.len) as u64) else { return false; }
    }
    var hdr = quic::QuicHeader {
        header_type:   quic::QuicHeaderType.Initial,
        version:       rfc::QUIC_VERSION_1,
        packet_number: 0,
        ..
    };
    guard hdr.dcid.try_set(odcid[..]) && hdr.scid.try_set(scid[..]) else { return false; }
    return quic::seal_packet(conn.tx_initial_space, hdr, 2, plain[..], out_pkt);
}

// #374: Server event queue must enforce QUIC_SRV_MAX_GLOBAL_EVENTS cap under un-polled traffic.
fn test_alert_374_srv_event_queue_cap(t: lit::T&) {
    t.run("Un-polled inbound traffic caps g_quic_srv_events at QUIC_SRV_MAX_GLOBAL_EVENTS and reuses freed nodes") { sub =>
        var srv_ep = quic::quic_server_open(SCAN_ALPN_P2P, 16, 30000);
        sub.assert_true(srv_ep.slot_idx >= 0, "open server endpoint");
        defer quic::quic_server_close(srv_ep);

        var init_pkt: u8[..1500] = [];
        sub.assert_true(make_scan_empty_tp_initial(init_pkt), "build empty-TP client Initial");
        var now_ns: u64 = 1000000000;
        for _ in 4200 {
            let _ = quic::quic_server_feed_datagram(srv_ep, init_pkt[..], "127.0.0.1", 55000, now_ns);
            now_ns += 5000000000;
            quic::quic_server_on_timeout(srv_ep, now_ns);
        }
        sub.assert_eq(
            quic::g_quic_srv_events.len,
            quic::QUIC_SRV_MAX_GLOBAL_EVENTS,
            "g_quic_srv_events capped at QUIC_SRV_MAX_GLOBAL_EVENTS",
        );

        var ev = quic::QuicServerEvent { .. };
        var polled: i64 = 0;
        while quic::quic_server_poll_event(srv_ep, ev) {
            sub.assert_true(ev.kind == quic::QuicServerEventKind.ConnectionClosed, "polled event intact");
            polled += 1;
        }
        sub.assert_true(polled > 0 && polled <= quic::QUIC_SRV_MAX_GLOBAL_EVENTS, "drained bounded queue");

        let _ = quic::quic_server_feed_datagram(srv_ep, init_pkt[..], "127.0.0.1", 55000, now_ns);
        now_ns += 5000000000;
        quic::quic_server_on_timeout(srv_ep, now_ns);
        sub.assert_true(quic::quic_server_poll_event(srv_ep, ev), "freelist reuses node after drain");
        sub.assert_eq(
            quic::g_quic_srv_events.len,
            quic::QUIC_SRV_MAX_GLOBAL_EVENTS,
            "freelist reuse avoids growing g_quic_srv_events past cap",
        );
    };
}

// #376: Server QuicConnState.Closed (Stateless Reset) emits ConnectionClosed and frees slot with idle_timeout_ms == 0.
fn test_alert_376_srv_closed_slot_cleanup_zero_idle(t: lit::T&) {
    t.run("Server Stateless Reset emits ConnectionClosed and schedules cleanup when idle_timeout_ms == 0") { sub =>
        var cli_ep = quic::QuicEndpoint { .. };
        var srv_ep = quic::QuicServerEndpoint { .. };
        var cli_cid: u64 = 0;
        var srv_cid: u64 = 0;
        var now_ns:  u64 = 1000000000;
        setup_scan_srv_pair(cli_ep, srv_ep, cli_cid, srv_cid, now_ns, 0);
        defer quic::quic_endpoint_close(cli_ep);
        defer quic::quic_server_close(srv_ep);

        let srv_idx = find_srv_slot_by_cid(srv_cid);
        sub.assert_true(srv_idx >= 0, "server slot active");
        let sslot .= quic::g_quic_srv_conns[srv_idx].value;
        sub.assert_eq(sslot.idle_timeout_ms, 0 as u64, "idle_timeout_ms == 0 configured");
        if sslot.conn.peer_reset_tokens.len == 0 {
            let tok: u8[16] = [0xB6; 16];
            sub.assert_true(sslot.conn.peer_reset_tokens.try_push(tok), "install reset token");
        }

        var sr_pkt: u8[..64] = [];
        let sr_pad: u8[4] = [0x5B; 4];
        sub.assert_true(sr_pkt.try_push(0x40), "short header byte");
        sub.assert_true(sr_pkt.try_append(sslot.conn.scid[..]), "matching SCID prefix");
        sub.assert_true(sr_pkt.try_append(sr_pad[..]), "random padding");
        sub.assert_true(sr_pkt.try_append(sslot.conn.peer_reset_tokens[0][..]), "16-byte reset token");

        let _ = quic::quic_server_feed_datagram(srv_ep, sr_pkt[..], "127.0.0.1", 55000, now_ns);
        sub.assert_true(sslot.conn.state == quic::QuicConnState.Closed, "server transitioned to Closed");
        sub.assert_false(sslot.pending_close_tx, "Stateless Reset suppresses CONNECTION_CLOSE tx");

        var tx_pkt:  u8[..1500] = [];
        var tx_ip:   u8[..64]   = [];
        var tx_port: u16        = 0;
        sub.assert_false(quic::quic_server_poll_transmit(srv_ep, now_ns, tx_pkt, tx_ip, tx_port), "no close tx");

        var srv_ev = quic::QuicServerEvent { .. };
        sub.assert_true(quic::quic_server_poll_event(srv_ep, srv_ev), "ConnectionClosed event queued");
        sub.assert_true(
            srv_ev.kind == quic::QuicServerEventKind.ConnectionClosed && srv_ev.conn_id == srv_cid,
            "ConnectionClosed emitted for Closed server slot",
        );

        let next_dl = quic::quic_server_next_timeout_ns(srv_ep);
        sub.assert_true(next_dl > now_ns, "drain deadline scheduled despite idle_timeout_ms == 0");

        quic::quic_server_on_timeout(srv_ep, next_dl);
        sub.assert_eq(find_srv_slot_by_cid(srv_cid), -1, "Closed server slot freed on deadline");
        sub.assert_eq(quic::g_quic_srv_endpoints[srv_ep.slot_idx].value.active_conns, 0 as u32, "active_conns == 0");
    };
}

// #377: Server close before ClientFinished must select Initial/Handshake space and clear app close reason.
fn test_alert_377_srv_close_pre_confirm_downgrade(t: lit::T&) {
    t.run("Server close before ClientFinished uses Handshake space and empties downgraded app reason") { sub =>
        let cli_seed: u8[32] = [0x51; 32];
        var cli_spki: u8[44] = [0; 44];
        make_scan_rpk_spki(cli_seed, cli_spki);
        let cli_cfg = make_scan_ep_cfg(cli_seed, cli_spki);
        var cli_ep, ok_cli = quic::quic_endpoint_open(cli_cfg);
        sub.assert_true(ok_cli, "open client endpoint");
        defer quic::quic_endpoint_close(cli_ep);

        var srv_ep = quic::quic_server_open(SCAN_ALPN_P2P, 16, 30000);
        sub.assert_true(srv_ep.slot_idx >= 0, "open server endpoint");
        defer quic::quic_server_close(srv_ep);

        var cert_pem: u8[>..] = [];
        var key_pem:  u8[>..] = [];
        let srv_priv: u8[32] = [0x52; 32];
        make_scan_srv_p256_creds(srv_priv, "scan.example.test", cert_pem, key_pem);

        var now_ns: u64 = 1000000000;
        let cli_tls_cfg = make_scan_srv_cli_tls_cfg();
        let cli_cid, ok_dial = quic::quic_endpoint_dial(
            cli_ep, "127.0.0.1", 4433, SCAN_ALPN_P2P, cli_tls_cfg, now_ns,
        );
        sub.assert_true(ok_dial, "dial client endpoint");

        var cli_hs = false;
        var srv_hs = false;
        var srv_cid: u64 = 0;
        for _ in 16 {
            let moved = pump_cli_srv_handshake_round(
                cli_ep, srv_ep, cert_pem[..], key_pem[..], now_ns, cli_hs, srv_hs, srv_cid, true,
            );
            now_ns += 1000000;
            if !moved { break; }
        }
        sub.assert_true(srv_cid != 0 && !srv_hs, "server paused before ClientFinished");

        let srv_idx = find_srv_slot_by_cid(srv_cid);
        let cli_idx = find_ep_slot_by_cid(cli_cid);
        sub.assert_true(srv_idx >= 0 && cli_idx >= 0, "both slots active");
        let sslot .= quic::g_quic_srv_conns[srv_idx].value;
        let cslot .= quic::g_quic_ep_conns[cli_idx].value;
        sub.assert_false(sslot.handshake_confirmed, "handshake_confirmed is false before ClientFinished");
        sub.assert_true(sslot.conn.tx_handshake_space.keys_installed, "tx_handshake_space keys installed");
        sub.assert_true(sslot.conn.tx_app_space.keys_installed, "tx_app_space keys already installed");

        quic::quic_server_close_conn(srv_ep, srv_cid, 0x1337, "secret-app-reason");
        var close_pkt: u8[..1500] = [];
        var dst_ip:    u8[..64]   = [];
        var dst_port:  u16        = 0;
        sub.assert_true(
            quic::quic_server_poll_transmit(srv_ep, now_ns, close_pkt, dst_ip, dst_port),
            "emit pre-confirm CONNECTION_CLOSE",
        );

        var ack = quic::AckFrame { .. };
        var plain: u8[..16384] = [];
        var htype = quic::QuicHeaderType.Initial;
        var rx_pid: u64 = 0;
        let now_us, _ = goose_core::div_rem_u64(now_ns, 1000);
        let consumed, res = quic_internal::process_single_coalesced_packet_with_plain(
            cslot.conn, close_pkt[..], close_pkt.len, now_us, ack, plain, htype, false, rx_pid,
        );
        sub.assert_true(res.handled && consumed > 0, "client decrypted server close in Handshake space");
        sub.assert_true(htype == quic::QuicHeaderType.Handshake, "downgraded to Handshake space (never 1-RTT)");
        sub.assert_true(cslot.conn.state == quic::QuicConnState.Draining, "client entered Draining");

        var f_idx: i64 = 0;
        let f, ok_f = quic::decode_frame_cursor(plain[..], f_idx);
        sub.assert_true(ok_f, "decode downgraded CONNECTION_CLOSE frame");
        sub.assert_true(f.frame_type == quic::QuicFrameType.ConnectionClose, "transport CONNECTION_CLOSE 0x1c");
        sub.assert_eq(f.error_code, rfc::QUIC_ERR_APPLICATION_ERROR, "error code mapped to APPLICATION_ERROR");
        sub.assert_eq(f.payload.len, 0 as i64, "application close reason phrase emptied on downgrade");
    };

    t.run("Server close after ClientFinished confirmation uses 1-RTT and preserves app reason") { sub =>
        var cli_ep = quic::QuicEndpoint { .. };
        var srv_ep = quic::QuicServerEndpoint { .. };
        var cli_cid: u64 = 0;
        var srv_cid: u64 = 0;
        var now_ns:  u64 = 1000000000;
        setup_scan_srv_pair(cli_ep, srv_ep, cli_cid, srv_cid, now_ns, 30000);
        defer quic::quic_endpoint_close(cli_ep);
        defer quic::quic_server_close(srv_ep);

        let srv_idx = find_srv_slot_by_cid(srv_cid);
        let cli_idx = find_ep_slot_by_cid(cli_cid);
        sub.assert_true(srv_idx >= 0 && cli_idx >= 0, "both slots active");
        sub.assert_true(quic::g_quic_srv_conns[srv_idx].value.handshake_confirmed, "handshake confirmed");

        quic::quic_server_close_conn(srv_ep, srv_cid, 0x1337, "post-hs-reason");
        var close_pkt: u8[..1500] = [];
        var dst_ip:    u8[..64]   = [];
        var dst_port:  u16        = 0;
        sub.assert_true(
            quic::quic_server_poll_transmit(srv_ep, now_ns, close_pkt, dst_ip, dst_port),
            "emit post-confirm 1-RTT CONNECTION_CLOSE_APP",
        );

        let cslot .= quic::g_quic_ep_conns[cli_idx].value;
        var plain: u8[..16384] = [];
        sub.assert_true(
            open_one_rtt_pkt_for_scan(cslot.conn.app_space, cslot.conn.scid.len as u8, close_pkt[..], plain),
            "decrypt 1-RTT CONNECTION_CLOSE_APP",
        );
        var f_idx: i64 = 0;
        let f, ok_f = quic::decode_frame_cursor(plain[..], f_idx);
        sub.assert_true(ok_f, "decode 1-RTT CONNECTION_CLOSE_APP");
        sub.assert_true(f.frame_type == quic::QuicFrameType.ConnectionCloseApp, "uses 0x1d application close");
        sub.assert_eq(f.error_code, 0x1337 as u64, "preserves application error code");
        sub.assert_true(core::ct_eq_bytes(f.payload, "post-hs-reason"), "preserves application close reason");
    };
}

fn main() {
    var runner = lit::new_runner("QUIC & HTTP/3 Security Scan Regression Suite (Batch 1 + 2A + 2B)");
    lit::run_case(runner, "Alert #357: H3 server WebTransport stream creation", test_alert_357_h3_stream_creation);
    lit::run_case(runner, "Alert #356: QPACK decoder isolation pre-activation", test_alert_356_qpack_decoder_isolation);
    lit::run_case(runner, "Alert #368: Unauthenticated Initial AA budget", test_alert_368_unauth_initial_aa_budget);
    lit::run_case(runner, "Alert #369: RESET_STREAM after DataRecvd FIN", test_alert_369_reset_after_fin_flow_control);
    lit::run_case(runner, "Alert #370: >64 closed stream evictions w/ stream 0 open", test_alert_370_closed_stream_eviction);
    lit::run_case(runner, "Alert #372: ep_emit_and_commit_stream_frame MAX_DATA", test_alert_372_ep_max_data_accounting);
    lit::run_case(runner, "Alert #373: Protocol error emits CONNECTION_CLOSE", test_alert_373_protocol_error_emits_close);
    lit::run_case(runner, "Alert #375: Closed slot cleanup w/ idle_timeout_ms == 0", test_alert_375_closed_slot_cleanup_zero_idle);
    lit::run_case(runner, "Alert #365: Empty 0x0039 transport params fail closed", test_alert_365_empty_tp_fails_closed);
    lit::run_case(runner, "Alert #366: Multipath unvalidated path_id > 0 AA budget", test_alert_366_mp_unvalidated_path_aa_budget);
    lit::run_case(runner, "Alert #367: Probe packet isolates from app frames", test_alert_367_probe_packet_no_app_piggyback);
    lit::run_case(runner, "Alert #371: Sparse PATH_ABANDON >= 100 preserves [64..100)", test_alert_371_mp_sparse_abandon_no_false_floor);
    lit::run_case(runner, "Alert #374: Server event queue global node cap", test_alert_374_srv_event_queue_cap);
    lit::run_case(runner, "Alert #376: Server Closed slot cleanup w/ idle_timeout_ms == 0", test_alert_376_srv_closed_slot_cleanup_zero_idle);
    lit::run_case(runner, "Alert #377: Server close pre-confirm downgrade & empty reason", test_alert_377_srv_close_pre_confirm_downgrade);
    lit::run_case(runner, "Alert #452: Partial trailing QPACK encoder byte replays blocked streams", test_alert_452_qpack_partial_trailing_replays_blocked);
    lit::run_case(runner, "Alert #462: QuicEndpoint stops trailing frames after CONNECTION_CLOSE", test_alert_462_ep_close_stops_trailing_frames);
    lit::run_case(runner, "Alert #463: QuicServerEndpoint stops trailing frames after CONNECTION_CLOSE", test_alert_463_srv_close_stops_trailing_frames);
    assert(lit::finish(runner));
}

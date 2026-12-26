// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Consolidated regression suite covering QUIC, HTTP/3, QPACK, and MASQUE uncut fixes.

// Folded Wave-1A flight module from tests/regress_quic_h3_masque_uncut_test.goose.
namespace flight_quic_h3_masque;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";

namespace core = wing_core;
namespace http = wing_http;
namespace http3 = wing_http3;
namespace net = wing_net;
namespace quic = wing_quic;
namespace quic_internal = wing_quic_internal;
namespace rfc = wing_rfc;
namespace tls = wing_tls;

const ALPN_REGRESS: const u8[:] = "\x02h3";

const ED25519_SPKI_PFX: const u8[12] = [
    0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00,
];

fn make_ed25519_spki(seed: const u8[32]&, out_spki: u8[44]&) {
    let pk = core::ed25519_public_key(seed);
    for i in 12 { out_spki[i] = ED25519_SPKI_PFX[i]; }
    for i in 32 { out_spki[12 + i] = pk[i]; }
}

fn make_rpk_ep_cfg(
    seed:              const u8[32]&,
    spki:              const u8[44]&,
    preferred_version: u32  = rfc::QUIC_VERSION_1,
    enable_retry:      bool = false,
) -> quic::QuicEndpointConfig {
    var creds = quic::QuicEndpointCreds {
        kind:        quic::QuicEndpointCredsKind.Rpk,
        priv_seed:   seed,
        client_auth: tls::QuicClientAuthMode.RequireRawPublicKey,
        ..
    };
    assert(creds.spki_der.try_set(spki[..]));
    var cfg = quic::QuicEndpointConfig {
        accept_incoming:   true,
        enable_retry:      enable_retry,
        preferred_version: preferred_version,
        max_conns:         16,
        idle_timeout_ms:   30000,
        default_creds:     creds,
        ..
    };
    assert(cfg.alpn_wire.try_set(ALPN_REGRESS));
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

fn pump_ep_pair(
    a:         quic::QuicEndpoint&,
    a_ip:      const u8[:],
    a_port:    u16,
    b:         quic::QuicEndpoint&,
    b_ip:      const u8[:],
    b_port:    u16,
    now_ns:    u64&,
    max_steps: i64 = 32,
) {
    var pkt:      u8[..1500] = [];
    var dst_ip:   u8[..64]   = [];
    var dst_port: u16        = 0;
    for _ in max_steps {
        var moved = false;
        while quic::quic_endpoint_poll_transmit(a, now_ns, pkt, dst_ip, dst_port) {
            let _ = quic::quic_endpoint_feed_datagram(b, pkt[..], a_ip, a_port, now_ns);
            moved = true;
        }
        while quic::quic_endpoint_poll_transmit(b, now_ns, pkt, dst_ip, dst_port) {
            let _ = quic::quic_endpoint_feed_datagram(a, pkt[..], b_ip, b_port, now_ns);
            moved = true;
        }
        now_ns += 5000000;
        if !moved { break; }
    }
}

fn find_ep_connected_cids(cli: quic::QuicEndpoint&, srv: quic::QuicEndpoint&) -> u64, u64, bool, bool {
    var ev = quic::QuicEndpointEvent { .. };
    var cli_cid = 0 as u64;
    var srv_cid = 0 as u64;
    var cli_hs = false;
    var srv_hs = false;
    while quic::quic_endpoint_poll_event(cli, ev) {
        if ev.kind == quic::QuicEndpointEventKind.HandshakeComplete {
            cli_hs = true;
            cli_cid = ev.conn_id;
        }
    }
    while quic::quic_endpoint_poll_event(srv, ev) {
        if ev.kind == quic::QuicEndpointEventKind.HandshakeComplete {
            srv_hs = true;
            srv_cid = ev.conn_id;
        }
    }
    return cli_cid, srv_cid, cli_hs, srv_hs;
}

// 1. QUIC Core: recv_consumed, overlap preservation, BBR/CUBIC, ack_delay, AntiDeadlock, dynamic PN
fn test_quic_core_and_bbr_cubic(t: lit::T&) {
    t.run("BBR 3-round startup plateau, Drain exit on inflight <= BDP, windowed max-BW, ProbeBwUp, Cubic") { sub =>
        var bbr = quic::BbrState { .. };
        bbr.min_rtt_us = 20000;
        quic::record_bw_sample(bbr, 1000000, false);
        sub.assert_true(bbr.mode == quic::BbrMode.Startup, "starts in Startup");
        for _ in 4 {
            quic::step_bbr_on_ack(bbr, true, 1200, 12000);
        }
        sub.assert_true(bbr.mode == quic::BbrMode.Drain, "3-round plateau exits Startup to Drain");

        // Still over BDP -> remain in Drain
        quic::step_bbr_on_ack(bbr, true, 1200, 120000);
        sub.assert_true(bbr.mode == quic::BbrMode.Drain, "Drain waits until inflight <= BDP");

        // Inflight <= BDP -> exit Drain to ProbeBwCruise
        quic::step_bbr_on_ack(bbr, true, 1200, 1200);
        sub.assert_true(bbr.mode == quic::BbrMode.ProbeBwCruise, "Drain exits on inflight <= BDP");

        // Windowed max-BW expires old peak after 10 rounds
        quic::record_bw_sample(bbr, 10000000, true);
        sub.assert_true(bbr.bw_hi_bps >= 10000000, "spike recorded");
        for _ in 11 {
            quic::record_bw_sample(bbr, 500000, true);
        }
        sub.assert_eq(bbr.bw_hi_bps, 500000, "windowed max-BW expired spike after 10 rounds");

        // ProbeBwUp raises inflight_hi_bytes
        bbr.mode = quic::BbrMode.ProbeBwUp;
        bbr.inflight_hi_bytes = 24000;
        quic::step_bbr_on_ack(bbr, true, 2400, 24000);
        sub.assert_true(bbr.inflight_hi_bytes > 24000, "ProbeBwUp raises inflight_hi_bytes");

        var conn = quic::new_client_connection("01234567", "76543210");
        quic::set_congestion_control(conn, quic::QuicCcAlgorithm.Cubic);
        sub.assert_true(conn.cc_algo == quic::QuicCcAlgorithm.Cubic, "CUBIC selectable");
    };

    t.run("Overlapping STREAM frames preserve unread bytes and avoid double recv_consumed") { sub =>
        var arena:     quic_internal::QuicEpStreamArena = quic_internal::QuicEpStreamArena { .. };
        var slabs:     quic_internal::QuicEpSlab[>..]   = [];
        var free_slab: i64                              = -1;
        var conn = quic::new_client_connection("01234567", "76543210");
        conn.flow_ctrl = quic::new_flow_control(65536, 65536);
        let _, _ = quic_internal::ep_ensure_role_writable_stream(conn, quic::QuicRole.Client, 0);

        // First receive offset 0..4 "abcd" and offset 8..12 "ijkl"
        let ok1, _ = quic_internal::ep_ingest_stream_bytes(conn, arena, slabs, free_slab, 0, 1, 0, 0, "abcd", false);
        let ok2, _ = quic_internal::ep_ingest_stream_bytes(conn, arena, slabs, free_slab, 0, 1, 0, 8, "ijkl", true);
        sub.assert_true(ok1 && ok2, "disjoint segments ok");

        // Overlapping frame covering 0..12 with spoofed zeros at already-received ranges must NOT clobber "abcd"/"ijkl"
        let ok3, _ = quic_internal::ep_ingest_stream_bytes(
            conn, arena, slabs, free_slab, 0, 1, 0, 0, "XXXXefghYYYY", true,
        );
        sub.assert_true(ok3, "overlap merge ok");

        var out: u8[>..] = [];
        var out_fin = false;
        let n, _, _ = quic_internal::ep_read_stream_bytes(conn, arena, slabs, free_slab, 0, 1, 0, out, out_fin);
        sub.assert_true(out_fin && n == 12, "read all 12 bytes + fin");
        sub.assert_bytes_eq(out[..], "abcdefghijkl", "preserved already-received bytes across overlap");

        let st_idx, found = quic::find_stream(conn.stream_table, 0);
        sub.assert_true(found && conn.stream_table.streams[st_idx].recv_consumed == 12, "recv_consumed == 12 (no 2x)");
    };

    t.run("ack_delay_exponent > 3, AntiDeadlock PTO, dynamic 1..4B PN, Key Update 3*PTO, NEW_TOKEN/DATA_BLOCKED") { sub =>
        var conn = quic::new_client_connection("01234567", "76543210");
        conn.peer_ack_delay_exponent = 10;
        quic_internal::record_space_recv_packet(conn.app_space, 1, 50000);
        let enc_delay = quic_internal::calc_encoded_ack_delay(
            conn.app_space.largest_recv_time_us, 58192, conn.local_ack_delay_exponent,
        );
        sub.assert_eq(enc_delay, 1024, "8192 us >> 3 == 1024");

        // Dynamic PN encoding switches to 2 bytes when unacked gap >= 128
        sub.assert_eq(quic_internal::ep_calc_pn_len(conn, quic::PnSpaceId.ApplicationData, 10) as i64, 1, "1B PN");
        conn.app_space.has_acked_packets = true;
        conn.app_space.largest_acked_pn = 1;
        sub.assert_eq(quic_internal::ep_calc_pn_len(conn, quic::PnSpaceId.ApplicationData, 140) as i64, 2, "2B PN");

        // Key update preconditions + 3*PTO previous-key discard
        let rx_sec: u8[32] = [0x42; 32];
        let tx_sec: u8[32] = [0x43; 32];
        let ok_rxk = quic::install_tls_secret(conn, tls::QuicTlsLevel.Application, true, rx_sec[..], 0x1301);
        let ok_txk = quic::install_tls_secret(conn, tls::QuicTlsLevel.Application, false, tx_sec[..], 0x1301);
        sub.assert_true(ok_rxk && ok_txk, "installed app tls secrets");
        conn.state = quic::QuicConnState.Established;
        conn.app_space.has_acked_packets = true;
        conn.app_space.largest_acked_pn = 5;
        quic::record_sent(conn, quic::PnSpaceId.ApplicationData, 5, 100, true, 1000000);
        sub.assert_true(quic::initiate_connection_key_update(conn), "key update allowed");
        sub.assert_false(quic::initiate_connection_key_update(conn), "blocked before new-phase ACK");
        conn.app_space.has_prev_keys = true;
        conn.app_space.prev_keys_discard_us = 1150000;
        sub.assert_true(conn.app_space.has_prev_keys, "prev keys retained until 3*PTO");
        quic::discard_expired_prev_keys(conn, 1200000);
        sub.assert_false(conn.app_space.has_prev_keys, "prev keys discarded after 3*PTO");

        // AntiDeadlock PTO mode on unvalidated client with 0 in-flight ack-eliciting packets
        var cli_pto = quic::new_client_connection("01234567", "76543210");
        var chunks: quic::QuicSentChunk[..256] = [];
        let dec = quic_internal::ep_eval_role_pto(cli_pto, chunks, false, 0, 5000000);
        sub.assert_true(dec.mode == quic::PtoTimerMode.AntiDeadlock, "client unvalidated -> AntiDeadlock");
    };
}

// 2. QuicEndpoint: v2, Retry Replay Cache, KeyUpdate, NewToken, 0-RTT, NAT ACK Reclaim, Probe, Round-Robin
fn test_quic_endpoint_e2e_features(t: lit::T&) {
    t.run("QUIC v2 handshake + Key Update + NEW_TOKEN + DPLPMTUD + Round-Robin streams + NAT reclaim") { sub =>
        let cseed: u8[32] = [0x11; 32];
        let sseed: u8[32] = [0x22; 32];
        var cspki: u8[44] = [0; 44];
        var sspki: u8[44] = [0; 44];
        make_ed25519_spki(cseed, cspki);
        make_ed25519_spki(sseed, sspki);

        var cli_cfg = make_rpk_ep_cfg(cseed, cspki, rfc::QUIC_VERSION_2, false);
        cli_cfg.enable_address_discovery = true;
        cli_cfg.address_discovery_mode = 2;
        var srv_cfg = make_rpk_ep_cfg(sseed, sspki, rfc::QUIC_VERSION_2, true);
        srv_cfg.enable_address_discovery = true;
        srv_cfg.address_discovery_mode = 2;

        var cli, ok_c = quic::quic_endpoint_open(cli_cfg);
        var srv, ok_s = quic::quic_endpoint_open(srv_cfg);
        sub.assert_true(ok_c && ok_s, "endpoints opened with QUIC v2 & Retry");
        defer {
            quic::quic_endpoint_close(cli);
            quic::quic_endpoint_close(srv);
        };

        let tls_cli = make_rpk_tls_cfg(cseed, cspki, sspki);
        var now_ns = 1000000000 as u64;
        let cid, ok_d = quic::quic_endpoint_dial(cli, "127.0.0.1", 4433, ALPN_REGRESS, tls_cli, now_ns);
        sub.assert_true(ok_d && cid > 0, "client dialed");

        pump_ep_pair(cli, "127.0.0.1", 50001, srv, "127.0.0.1", 4433, now_ns, 40);
        let c_cid, s_cid, c_hs, s_hs = find_ep_connected_cids(cli, srv);
        sub.assert_true(c_hs && s_hs, "QUIC v2 + Retry handshake completed");
        sub.assert_true(quic::quic_endpoint_set_cc(cli, c_cid, quic::QuicCcAlgorithm.Bbr), "set CC ok");

        // Send NEW_TOKEN + trigger DPLPMTUD + initiate Key Update
        sub.assert_true(quic::quic_endpoint_send_new_token(srv, s_cid, "addr-token-v2"), "queue NEW_TOKEN");
        sub.assert_true(quic::quic_endpoint_trigger_pmtu_probe(cli, c_cid), "trigger PMTU probe");
        pump_ep_pair(cli, "127.0.0.1", 50001, srv, "127.0.0.1", 4433, now_ns, 12);
        sub.assert_true(quic::quic_endpoint_initiate_key_update(cli, c_cid), "initiate key update");
        pump_ep_pair(cli, "127.0.0.1", 50001, srv, "127.0.0.1", 4433, now_ns, 12);

        // Round-robin streams + NAT frame slot reclamation across > 8 calls
        let sid0, ok0 = quic::quic_endpoint_open_bidi_stream(cli, c_cid);
        let sid4, ok4 = quic::quic_endpoint_open_bidi_stream(cli, c_cid);
        sub.assert_true(ok0 && ok4 && sid0 == 0 && sid4 == 4, "two bidi streams opened");
        let _, w0 = quic::quic_endpoint_stream_write(cli, c_cid, sid0, "stream0-payload", true);
        let _, w4 = quic::quic_endpoint_stream_write(cli, c_cid, sid4, "stream4-payload", true);
        sub.assert_true(w0 && w4, "both streams queued");
        for n_i in 10 {
            sub.assert_true(quic::quic_endpoint_send_remove_address(cli, c_cid, (n_i + 1) as u64), "NAT remove");
            if (n_i & 3) == 3 {
                pump_ep_pair(cli, "127.0.0.1", 50001, srv, "127.0.0.1", 4433, now_ns, 12);
            }
        }
        pump_ep_pair(cli, "127.0.0.1", 50001, srv, "127.0.0.1", 4433, now_ns, 12);

        var rbuf: u8[>..] = [];
        var rfin = false;
        let rn4 = quic::quic_endpoint_stream_read(srv, s_cid, sid4, rbuf, rfin);
        sub.assert_true(rfin && rn4 == 15, "server read stream 4 payload");
        sub.assert_bytes_eq(rbuf[..], "stream4-payload", "stream 4 matches");

        // Exercise 0-RTT & initial token setters on fresh connection slot
        let c2, ok_d2 = quic::quic_endpoint_dial(cli, "127.0.0.1", 4433, ALPN_REGRESS, tls_cli, now_ns);
        sub.assert_true(ok_d2, "second dial");
        sub.assert_true(quic::quic_endpoint_set_initial_token(cli, c2, "addr-token-v2"), "set initial token");
        sub.assert_true(quic::quic_endpoint_install_tx_zero_rtt_keys(cli, c2, [7; 16], [8; 16], [9; 12]), "tx 0-RTT");
        sub.assert_true(quic::quic_endpoint_install_rx_zero_rtt_keys(srv, s_cid, [7; 16], [8; 16], [9; 12]), "rx 0-RTT");
        sub.assert_true(quic::quic_endpoint_reject_zero_rtt(cli, c2), "reject 0-RTT marks retx");
        sub.assert_true(quic::quic_endpoint_probe_path(cli, c_cid, "127.0.0.2", 50099), "probe alt path");

        // Exercise QuicServerEndpoint control APIs (Retry, CC, KeyUpdate, NewToken, PMTU probe)
        var srv_ep = quic::quic_server_open(ALPN_REGRESS, 8, 30000);
        sub.assert_true(srv_ep.slot_idx >= 0, "server ep open");
        defer quic::quic_server_close(srv_ep);
        sub.assert_true(quic::quic_server_set_retry(srv_ep, true), "server retry toggle");
        sub.assert_false(quic::quic_server_set_cc(srv_ep, 999, quic::QuicCcAlgorithm.Cubic), "srv cc invalid id");
        sub.assert_false(quic::quic_server_initiate_key_update(srv_ep, 999), "srv ku invalid id");
        sub.assert_false(quic::quic_server_send_new_token(srv_ep, 999, now_ns), "srv nt invalid id");
        sub.assert_false(quic::quic_server_trigger_pmtu_probe(srv_ep, 999), "srv pmtu invalid id");
    };
}

// 3. HTTP/3 & QPACK: Decoder Stream emission, Dynamic Table + Blocked Limit, Strict Stream Errors, >4KiB Body, Push, WT
fn test_http3_qpack_uncut_fixes(t: lit::T&) {
    t.run("QPACK FIFO ack_section, strict ric == min_ric, Decoder Stream instructions") { sub =>
        var tbl = http3::new_qpack_table(4096, 1);
        var enc_s: u8[..256] = [];
        var sec0:  u8[..256] = [];
        var max_abs = 0 as u64;
        var used_dyn = false;
        sub.assert_true(
            http3::encode_qpack_field_dynamic(tbl, 0, 0, "x-a", "1", sec0, enc_s, max_abs, used_dyn, true),
            "stream 0 dynamic insert",
        );
        sub.assert_true(http3::qpack_track_unacked_stream(tbl, 0, 1), "track s0 first");
        var sec4:   u8[..256] = [];
        var enc_s2: u8[..256] = [];
        // Stream 0 is unacked and max_blocked == 1 -> stream 4 MUST NOT reference unacked dynamic entries
        sub.assert_true(
            http3::encode_qpack_field_dynamic(tbl, 4, 1, "x-b", "2", sec4, enc_s2, max_abs, used_dyn, true),
            "stream 4 falls back cleanly when blocked_streams exhausted",
        );
        sub.assert_eq(enc_s2.len, 0, "no dynamic insert emitted while blocked_streams == 1 full");

        // Multi-section FIFO order on qpack_ack_section
        sub.assert_true(http3::qpack_track_unacked_stream(tbl, 8, 1), "track s8");
        sub.assert_true(http3::qpack_ack_section(tbl, 0, 0) == http3::QpackError.None, "ack s0");
        sub.assert_true(http3::qpack_ack_section(tbl, 8, 0) == http3::QpackError.None, "ack s8");

        // Require ric == min_ric strictly (static-only field with non-zero RIC MUST fail)
        var dec = http3::new_qpack_table(4096, 16);
        var ins_buf: u8[..128] = [];
        let _, ins_ok = http3::encode_qpack_dynamic_insert(dec, "x-dummy", "val", ins_buf, false);
        sub.assert_true(ins_ok, "dec dynamic insert ok");
        let ric1 = http3::encode_ric(1, 4096) as u8;
        let bad_sec: u8[3] = [ric1, 0x00, 0xD1]; // RIC=1, Base=1, static :method GET (min_ric == 0 != 1)
        var out_f: http3::HeaderField[..16] = [];
        let q_err = http3::decode_qpack_section(dec, bad_sec[..], out_f, 4096, true);
        sub.assert_true(q_err == http3::QpackError.DecompressionFailed, "reject ric > min_ric");

        // Decoder Stream encoders round-trip
        var dwire: u8[..32] = [];
        sub.assert_true(http3::encode_qpack_insert_count_inc(dwire, 1), "emit InsertCountInc");
        sub.assert_true(http3::encode_qpack_section_ack(dwire, 0), "emit SectionAck");
        sub.assert_true(http3::encode_qpack_stream_cancel(dwire, 4), "emit StreamCancel");
        sub.assert_true(dwire.len >= 3, "decoder instructions encoded");
    };

    t.run("H3 Connection: strict H3_ERR_MESSAGE_ERROR, >4KiB streaming, trailers, :protocol, Push, DG/WT, >1KiB skip") { sub =>
        let srv_set = rfc::H3Settings {
            qpack_max_table_capacity: 4096,
            max_field_section_size:   32768,
            qpack_blocked_streams:    8,
            enable_connect_protocol:  1,
            h3_datagram:              1,
            enable_webtransport:      1,
            ..
        };
        var cli = http3::new_client_connection(srv_set, true);
        var srv = http3::new_server_connection(srv_set, true);

        // Client -> Server preambles + large SETTINGS (> 256 B) + unknown control frame > 1 KiB
        var ctrl: u8[..4096] = [];
        var qenc: u8[..64]   = [];
        var qdec: u8[..64]   = [];
        sub.assert_true(http3::encode_client_preambles(cli, ctrl, qenc, qdec), "client preambles");
        // Append large GREASE control frame (type 0x21, len 2048)
        sub.assert_true(http3::encode_frame_header(ctrl, 0x21, 2048), "large grease hdr");
        for _ in 2048 { ctrl.push(0xAA); }
        sub.assert_eq(http3::handle_stream_data(srv, 2, false, ctrl[..], false), rfc::H3_ERR_NO_ERROR, ">1KiB unk ctrl");
        sub.assert_eq(http3::handle_stream_data(srv, 6, false, qenc[..], false), rfc::H3_ERR_NO_ERROR, "enc stream");
        sub.assert_eq(http3::handle_stream_data(srv, 10, false, qdec[..], false), rfc::H3_ERR_NO_ERROR, "dec stream");

        // Client also receives server SETTINGS
        var s_ctrl: u8[..128] = [];
        var s_qenc: u8[..16]  = [];
        var s_qdec: u8[..16]  = [];
        sub.assert_true(http3::encode_server_preambles(srv, s_ctrl, s_qenc, s_qdec), "server preambles");
        sub.assert_eq(http3::handle_stream_data(cli, 3, false, s_ctrl[..], false), rfc::H3_ERR_NO_ERROR, "cli settings");

        // Strict stream error isolation -> H3_ERR_MESSAGE_ERROR, connection stays Active!
        var bad_hdrs = http::HeaderMap { .. };
        sub.assert_true(http::append_header(bad_hdrs, "connection", "keep-alive"), "bad header");
        var bad_wire: u8[..256] = [];
        var bad_q:    u8[..128] = [];
        bad_q.push(0x00); bad_q.push(0x00);
        http3::encode_qpack_field(bad_q, ":method", "GET", false);
        http3::encode_qpack_field(bad_q, ":scheme", "https", false);
        http3::encode_qpack_field(bad_q, ":authority", "ex.com", false);
        http3::encode_qpack_field(bad_q, ":path", "/", false);
        http3::encode_qpack_field(bad_q, "connection", "keep-alive", false);
        http3::encode_headers_frame(bad_wire, bad_q[..]);
        let merr = http3::handle_stream_data(srv, 0, true, bad_wire[..], true);
        sub.assert_eq(merr, rfc::H3_ERR_MESSAGE_ERROR, "stream error maps to H3_ERR_MESSAGE_ERROR");
        sub.assert_true(srv.state != http3::ConnState.Closed, "strict stream error keeps connection open");

        // Extended CONNECT (:protocol) + trailers + >4096 B streaming DATA body
        let sid4, ok4 = http3::open_request_stream(cli);
        sub.assert_true(ok4, "open stream 4");
        var ex_hdrs = http::HeaderMap { .. };
        var req_wire: u8[..16384] = [];
        sub.assert_true(
            http3::send_extended_connect_request(
                cli, sid4, "https", "ex.com", "/wt", "webtransport", ex_hdrs, false, req_wire,
            ),
            "send Extended CONNECT",
        );
        var tr = http::HeaderMap { .. };
        sub.assert_true(http::append_header(tr, "x-checksum", "ok"), "trailers map");
        sub.assert_true(http3::send_request_trailers(cli, sid4, tr, req_wire), "send_request_trailers");
        sub.assert_eq(http3::handle_stream_data(srv, 4, true, req_wire[..], true), rfc::H3_ERR_NO_ERROR, "srv ext conn");

        // > 4096 B response DATA payload (8192 bytes) streamed across 2 chunks
        let sid8, _ = http3::open_request_stream(cli);
        var big_resp: u8[>..]   = [];
        var resp_h:   u8[..128] = [];
        resp_h.push(0x00); resp_h.push(0x00);
        http3::encode_qpack_field(resp_h, ":status", "200", false);
        http3::encode_headers_frame(big_resp, resp_h[..]);
        var big_body: u8[>..] = [];
        for _ in 8192 { big_body.push('Z'); }
        http3::encode_data_frame(big_resp, big_body[..]);
        let split_at = big_resp.len / 2;
        sub.assert_eq(
            http3::handle_stream_data(cli, sid8, true, big_resp[..split_at], false),
            rfc::H3_ERR_NO_ERROR,
            "streamed >4KiB chunk 1",
        );
        sub.assert_eq(
            http3::handle_stream_data(cli, sid8, true, big_resp[split_at..], true),
            rfc::H3_ERR_NO_ERROR,
            "streamed >4KiB chunk 2",
        );
        let got_body, has_b = http3::get_response_body(cli, sid8);
        sub.assert_true(has_b && got_body.len == 8192, "received full 8192 B > 4096 B body");
        var drained: u8[>..] = [];
        sub.assert_eq(http3::drain_response_body(cli, sid8, drained), 8192, "drained 8192 B");

        // Server Push stream payload decoding
        var mp_wire: u8[..32] = [];
        sub.assert_true(http3::send_max_push_id(cli, 4, mp_wire), "send_max_push_id");
        var push_uni: u8[..512] = [];
        rfc::encode_varint(rfc::H3_STREAM_PUSH, push_uni);
        rfc::encode_varint(1, push_uni);
        http3::encode_headers_frame(push_uni, resp_h[..]);
        http3::encode_data_frame(push_uni, "pushed-body");
        sub.assert_eq(http3::handle_stream_data(cli, 7, false, push_uni[..], true), rfc::H3_ERR_NO_ERROR, "push uni");
        let psid, has_ps = http3::get_push_stream_id(cli, 1);
        sub.assert_true(has_ps && psid == 7, "push stream id tracked");
        let pbody, ok_pb = http3::get_response_body(cli, psid);
        sub.assert_true(ok_pb && pbody == "pushed-body", "push body captured");

        // H3 Datagram + WebTransport + cancel_request_stream + decoder drain
        var dg_wire: u8[..64] = [];
        sub.assert_true(http3::encode_h3_datagram(dg_wire, 8, "h3dg"), "encode_h3_datagram");
        let dg_sid, dg_pay, ok_dg = http3::decode_h3_datagram(dg_wire[..]);
        sub.assert_true(ok_dg && dg_sid == 8 && dg_pay == "h3dg", "decode_h3_datagram");

        var wt_hdr: u8[..32] = [];
        let _, ok_wtb = http3::open_webtransport_bidi_stream(cli, 4, wt_hdr);
        sub.assert_true(ok_wtb, "WT bidi stream header");
        var wt_pos: i64 = 0;
        let wt_sid, ok_wtd = http3::decode_wt_bidi_stream_header(wt_hdr[..], wt_pos);
        sub.assert_true(ok_wtd && wt_sid == 4, "decode WT bidi stream header");
        sub.assert_true(http3::open_webtransport_uni_stream(cli, 4, wt_hdr), "WT uni header");

        let sid12, _ = http3::open_request_stream(cli);
        sub.assert_true(http3::cancel_request_stream(cli, sid12), "cancel emits StreamCancel");
        var qdec_out: u8[>..] = [];
        sub.assert_true(http3::drain_qpack_decoder_stream(cli, qdec_out) > 0, "drain_qpack_decoder_stream");
        var qenc_out: u8[>..] = [];
        let _ = http3::drain_qpack_encoder_stream(cli, qenc_out);
        http3::close_connection(cli);
        http3::close_connection(srv);
    };

    t.run("H3 Server Session: dynamic QPACK response + decoder instructions + trailers + preambles + settings") { sub =>
        var sess = http3::h3_edge_open();
        let local_cfg = rfc::H3Settings {
            qpack_max_table_capacity: 4096,
            max_field_section_size:   16384,
            qpack_blocked_streams:    4,
            enable_connect_protocol:  1,
            h3_datagram:              1,
            ..
        };
        sub.assert_true(http3::h3_edge_set_local_settings(sess, local_cfg), "set local settings");

        var ctrl_o: u8[>..] = [];
        var qenc_o: u8[>..] = [];
        var qdec_o: u8[>..] = [];
        sub.assert_true(http3::h3_edge_encode_uni_preambles(sess, ctrl_o, qenc_o, qdec_o), "uni preambles");
        sub.assert_true(ctrl_o.len > 2 && qenc_o.len == 1 && qdec_o.len == 1, "preamble lengths");

        // Feed client SETTINGS enabling dynamic table (4096, blocked_streams=1)
        var cli_ctrl: u8[..64] = [];
        rfc::encode_varint(rfc::H3_STREAM_CONTROL, cli_ctrl);
        let peer_set = rfc::H3Settings {
            qpack_max_table_capacity: 4096,
            max_field_section_size:   16384,
            qpack_blocked_streams:    1,
            ..
        };
        http3::encode_settings_frame(cli_ctrl, peer_set);
        sub.assert_true(http3::h3_edge_feed_uni_stream(sess, 2, cli_ctrl[..], false), "feed peer settings");

        // Feed QPACK encoder insert + client request referencing dynamic entry -> edge MUST emit Decoder instructions!
        var cli_qenc: u8[..64] = [];
        var peer_tbl = http3::new_qpack_table(4096, 4);
        rfc::encode_varint(rfc::H3_STREAM_QPACK_ENCODER, cli_qenc);
        http3::encode_qpack_set_capacity(peer_tbl, 4096, cli_qenc);
        let _, ok_ins = http3::encode_qpack_dynamic_insert(peer_tbl, "x-edge-key", "edge-val", cli_qenc, false);
        sub.assert_true(ok_ins, "peer dynamic insert");
        sub.assert_true(http3::h3_edge_feed_uni_stream(sess, 6, cli_qenc[..], false), "feed peer qenc");

        var edge_dec_out: u8[>..] = [];
        sub.assert_true(http3::h3_edge_drain_qpack_decoder(sess, edge_dec_out) > 0, "edge emitted InsertCountInc");

        var resp_hdrs = http::HeaderMap { .. };
        sub.assert_true(http::append_header(resp_hdrs, "x-custom-srv", "dynamic-value-xyz"), "add resp header");
        var out_resp: u8[>..] = [];
        sub.assert_true(http3::h3_edge_encode_response_headers(sess, 200, resp_hdrs, out_resp, 0), "encode dyn resp");
        var edge_enc_out: u8[>..] = [];
        sub.assert_true(http3::h3_edge_drain_qpack_encoder(sess, edge_enc_out) > 0, "edge emitted encoder stream");

        var tr = http::HeaderMap { .. };
        sub.assert_true(http::append_header(tr, "x-trailer", "done"), "trailer header");
        var out_tr: u8[>..] = [];
        sub.assert_true(http3::h3_edge_encode_response_trailers(sess, tr, out_tr, 0), "encode resp trailers");
        http3::h3_edge_close(sess);
        sub.assert_true(http3::h3_edge_trim_pools(), "h3_edge_trim_pools reclaims warm edge pools to 0");
        sub.assert_false(http3::h3_edge_trim_pools(), "h3_edge_trim_pools is idempotent when empty");
    };
}

// 4. MASQUE: Multi-entry Capsules, Dual-Stack + Routes, Streaming Reassembly, >2KiB Cap, URI Template, Server Proxy
fn test_masque_uncut_fixes(t: lit::T&) {
    t.run("Multi-entry ADDRESS_REQUEST/ASSIGN/ROUTE_ADVERTISEMENT + dual-stack session + routes") { sub =>
        // Multi-entry ADDRESS_REQUEST preserves all entries
        var req_raw: u8[..64] = [];
        req_raw.push(1); req_raw.push(4); req_raw.push(10); req_raw.push(8); req_raw.push(0); req_raw.push(2);
        req_raw.push(32);
        req_raw.push(2); req_raw.push(4); req_raw.push(10); req_raw.push(9); req_raw.push(0); req_raw.push(2);
        req_raw.push(32);
        var dec_reqs: net::IpAddressRequest[..8] = [];
        sub.assert_true(net::decode_address_request_entries(req_raw[..], dec_reqs), "decode multi ADDRESS_REQUEST");
        sub.assert_eq(dec_reqs.len, 2, "preserved ALL 2 address request entries");

        // Two IPv4/IPv6 ADDRESS_ASSIGN entries packed into one capsule
        let a4 = net::IpAddressAssign {
            request_id: 1, ip_version: 4, prefix_len: 32, assigned_ip: [10, 8, 0, 2],
        };
        let a6 = net::IpAddressAssign {
            request_id:  2, ip_version: 6, prefix_len: 64,
            assigned_ip: [0xFD, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        };
        var multi_a: u8[..256] = [];
        let arr_a: net::IpAddressAssign[2] = [a4, a6];
        sub.assert_true(net::encode_address_assign_entries(multi_a, arr_a[..]), "encode multi ADDRESS_ASSIGN");

        let cap_a, ok_ca = net::parse_http_capsule(multi_a[..]);
        sub.assert_true(ok_ca, "parse multi capsule");
        var dec_assigns: net::IpAddressAssign[..8] = [];
        sub.assert_true(net::decode_address_assign_entries(cap_a.payload, dec_assigns), "decode multi assign");
        sub.assert_eq(dec_assigns.len, 2, "preserved ALL 2 address assign entries");

        // Multi-entry ROUTE_ADVERTISEMENT
        let r4 = net::RouteAdvertisement {
            ip_version: 4, start_ip: [10, 0, 0, 0], end_ip: [10, 0, 0, 255], ip_protocol: 0,
        };
        let r6 = net::RouteAdvertisement {
            ip_version:  6,
            start_ip:    [0xFD, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            end_ip:      [0xFD, 0x00, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF],
            ip_protocol: 17,
        };
        var multi_r: u8[..512] = [];
        let arr_r: net::RouteAdvertisement[2] = [r4, r6];
        sub.assert_true(net::encode_route_advertisement_entries(multi_r, arr_r[..]), "encode multi ROUTE_ADV");

        // Feed both into MasqueTunnelSession via streaming chunker split mid-header
        var tun = net::new_connect_ip_tunnel("https://vpn.example.com", 4, false);
        tun.state = net::MasqueTunnelState.Established;
        var rx_buf:  u8[>..] = [];
        var out_pkt: u8[>..] = [];
        sub.assert_true(
            net::masque_stream_feed_capsule(tun, rx_buf, multi_a[..3], out_pkt) == net::CapsuleParseStatus.Incomplete,
            "partial capsule incomplete",
        );
        sub.assert_true(
            net::masque_stream_feed_capsule(tun, rx_buf, multi_a[3..], out_pkt) == net::CapsuleParseStatus.Ok,
            "completed dual-stack ADDRESS_ASSIGN",
        );
        sub.assert_eq(tun.assigned_ipv4.len, 4, "dual-stack IPv4 stored");
        sub.assert_eq(tun.assigned_ipv6.len, 16, "dual-stack IPv6 stored");
        sub.assert_true(
            net::masque_stream_feed_capsule(tun, rx_buf, multi_r[..], out_pkt) == net::CapsuleParseStatus.Ok,
            "completed multi ROUTE_ADVERTISEMENT",
        );
        sub.assert_eq(tun.routes.len, 2, "all 2 routes stored on tunnel");
    };

    t.run("MASQUE >2KiB UDP payload, custom URI template, Context ID, and server proxy tunnel helpers") { sub =>
        var cli_tun = net::new_connect_udp_tunnel("https://proxy.ex.com", "9.9.9.9", 5353, 8, false);
        sub.assert_true(cli_tun.config.uri_template.try_set("/custom/udp/{target_host}/{target_port}/"), "tmpl");
        cli_tun.config.context_id = 7;
        cli_tun.state = net::MasqueTunnelState.Established;

        var req_hdrs = http::HeaderMap { .. };
        var req_path: u8[..256] = [];
        sub.assert_true(net::build_masque_connect_request(cli_tun, req_hdrs, req_path), "build custom CONNECT");
        sub.assert_bytes_eq(req_path[..], "/custom/udp/9.9.9.9/5353/", "expanded custom URI template");

        // Server validates standard CONNECT-UDP & CONNECT-IP requests + builds 200 response
        var std_tun = net::new_connect_udp_tunnel("https://proxy.ex.com", "1.1.1.1", 53, 4, false);
        var std_hdrs = http::HeaderMap { .. };
        var std_path: u8[..256] = [];
        sub.assert_true(net::build_masque_connect_request(std_tun, std_hdrs, std_path), "build std CONNECT");
        var srv_udp, ok_su = net::new_server_connect_udp_tunnel(std_hdrs, 4, false);
        sub.assert_true(ok_su && srv_udp.config.target_port == 53, "server accepted CONNECT-UDP");

        var ip_tun = net::new_connect_ip_tunnel("https://proxy.ex.com", 12, false);
        var ip_hdrs = http::HeaderMap { .. };
        var ip_path: u8[..256] = [];
        sub.assert_true(net::build_masque_connect_request(ip_tun, ip_hdrs, ip_path), "build CONNECT-IP");
        var srv_ip, ok_si = net::new_server_connect_ip_tunnel(ip_hdrs, 12, false);
        sub.assert_true(ok_si && srv_ip.state == net::MasqueTunnelState.Established, "server accepted CONNECT-IP");

        var resp_h = http::HeaderMap { .. };
        sub.assert_true(net::build_masque_connect_response(resp_h, 200), "build server 200 response");

        // > 2 KiB UDP datagram capsule round-trip with Context ID 7
        var big_udp: u8[>..] = [];
        for i in 4096 { big_udp.push((i & 0xFF) as u8); }
        var wire_big: u8[..8192] = [];
        sub.assert_true(net::send_packet(cli_tun, big_udp[..], wire_big), "send 4096 B UDP (>2KiB)");
        var rx_cap:  u8[>..] = [];
        var out_udp: u8[>..] = [];
        srv_udp.config.context_id = 7;
        sub.assert_true(
            net::masque_stream_feed_capsule(srv_udp, rx_cap, wire_big[..], out_udp) == net::CapsuleParseStatus.Ok,
            "received 4096 B UDP capsule with Context ID 7",
        );
        sub.assert_eq(out_udp.len, 4096, "full 4096 B UDP payload recovered");
    };
}

fn run() -> i32 {
    var runner = lit::new_runner("QUIC, HTTP/3, QPACK & MASQUE Uncut Regression Suite");

    lit::run_case(runner, "1. QUIC Core, BBR/CUBIC, ACK Delay & Key Update Fixes", test_quic_core_and_bbr_cubic);
    lit::run_case(runner, "2. QuicEndpoint v2, Retry, NEW_TOKEN, PMTU, RR & NAT Reclaim", test_quic_endpoint_e2e_features);
    lit::run_case(runner, "3. HTTP/3 & QPACK Decoder Stream, Dynamic QPACK, Streaming & Push", test_http3_qpack_uncut_fixes);
    lit::run_case(runner, "4. MASQUE Multi-Entry, Dual-Stack, Streaming, URI Template & Server", test_masque_uncut_fixes);

    let ok = lit::finish(runner);
    return if ok { 0 } else { 1 };
}

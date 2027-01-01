// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Regression suite for client/ and realtime/ security alerts (#378-#379, #429-#430).
//
// RUN: goose build -o %t.exe %s
// RUN: %t.exe
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace client = wing_client;
namespace client_internal = wing_client_internal;
namespace core = wing_core;
namespace http = wing_http;
namespace net = wing_net;
namespace quic = wing_quic;
namespace realtime = wing_realtime;
namespace rfc = wing_rfc;
namespace security = wing_security;
namespace tls = wing_tls;

// ---- Shared Helpers --------------------------------------------------------

struct WsSessionLoopArg {
    srv_fd:         i64  = -1,
    idle_timeout_s: u32  = 1,
    max_lifetime_s: u32  = 0,
    send_pings:     bool = false,
}

thread_fn ws_session_loop_worker(arg: WsSessionLoopArg) {
    var ws = realtime::WebSocketSession {
        is_client:                false,
        idle_timeout_s:           arg.idle_timeout_s,
        max_lifetime_s:           arg.max_lifetime_s,
        send_pings_automatically: arg.send_pings,
        ..
    };
    var in_buf:   u8[..16384] = [];
    var frag_buf: u8[..16384] = [];
    var out_wire: u8[..16384] = [];
    realtime::serve_ws_session_buf(arg.srv_fd, ws, in_buf, frag_buf, out_wire);
}

fn recv_ws_frames_until_close(
    cli_fd:      i64,
    max_wait_ms: i64,
    saw_ping:    bool&,
    close_code:  u16&,
    reason_out:  u8[..128]&,
) -> bool {
    var ws_cli = realtime::WebSocketSession { is_client: true, .. };
    var rx_buf: u8[..16384] = [];
    var chunk:  u8[..4096]  = [];
    var reply:  u8[..512]   = [];
    let deadline = goose_core::add_sat_i64(clock_ns(), goose_core::mul_sat_i64(max_wait_ms, 1000000));
    saw_ping = false;
    close_code = 0;
    reason_out.clear();

    while clock_ns() < deadline {
        var view = realtime::WsMessageView { .. };
        let consumed, handled = realtime::consume_frame_view(ws_cli, rx_buf[..], view, reply);
        if handled && consumed > 0 {
            rx_buf.compact_wire_buffer(consumed);
            if view.opcode == rfc::WS_OPCODE_PING {
                saw_ping = true;
            }
            if view.opcode == rfc::WS_OPCODE_CLOSE {
                close_code = view.close_code;
                let _ = reason_out.try_set(view.close_reason);
                return true;
            }
            continue;
        }
        chunk.clear();
        let nr = net::tcp_recv(cli_fd, chunk, 4096, 100);
        if nr == -2 { continue; }
        if nr <= 0 { break; }
        guard rx_buf.try_append(chunk[..nr]) else { break; }
    }
    return false;
}

fn make_tcp_loopback_pair(lis_out: i64&, cli_out: i64&, srv_out: i64&) -> bool {
    lis_out = net::tcp_listen("127.0.0.1", 0, 8);
    guard lis_out > 0 else { return false; }
    let port = net::tcp_getsockname_port(lis_out);
    cli_out = net::tcp_connect("127.0.0.1", port, 2000);
    guard cli_out > 0 else { net::tcp_close(lis_out); lis_out = -1; return false; }
    srv_out = net::tcp_accept(lis_out, 2000);
    guard srv_out > 0 else {
        net::tcp_close(cli_out);
        net::tcp_close(lis_out);
        cli_out = -1;
        lis_out = -1;
        return false;
    }
    return true;
}

// ---- Alert #378: WebSocket session idle/lifetime/auto-ping timers ----------

fn test_alert_378_ws_session_timers(t: lit::T&) {
    t.run("Idle peer is closed after idle_timeout_s with Close frame") { sub =>
        var lis: i64 = -1;
        var cli: i64 = -1;
        var srv: i64 = -1;
        sub.assert_true(make_tcp_loopback_pair(lis, cli, srv), "loopback pair");
        defer {
            if cli > 0 { net::tcp_close(cli); }
            if lis > 0 { net::tcp_close(lis); }
        };

        let arg = WsSessionLoopArg { srv_fd: srv, idle_timeout_s: 1, max_lifetime_s: 0, send_pings: false };
        let th = thread_spawn(ws_session_loop_worker, arg);

        var saw_ping = false;
        var close_code: u16       = 0;
        var reason:     u8[..128] = [];
        let got_close = recv_ws_frames_until_close(cli, 4500, saw_ping, close_code, reason);
        sub.assert_true(thread_wait(th), "worker exited");
        sub.assert_true(got_close, "received idle timeout Close frame");
        sub.assert_false(saw_ping, "no auto-ping when send_pings_automatically=false");
        sub.assert_eq(close_code, rfc::WS_STATUS_NORMAL, "Close code 1000");
        sub.assert_bytes_eq(reason[..], "Idle timeout", "Close reason");
    };

    t.run("Auto-ping fires at half idle timeout and idle peer still closes") { sub =>
        var lis: i64 = -1;
        var cli: i64 = -1;
        var srv: i64 = -1;
        sub.assert_true(make_tcp_loopback_pair(lis, cli, srv), "loopback pair");
        defer {
            if cli > 0 { net::tcp_close(cli); }
            if lis > 0 { net::tcp_close(lis); }
        };

        let arg = WsSessionLoopArg { srv_fd: srv, idle_timeout_s: 1, max_lifetime_s: 0, send_pings: true };
        let th = thread_spawn(ws_session_loop_worker, arg);

        var saw_ping = false;
        var close_code: u16       = 0;
        var reason:     u8[..128] = [];
        let got_close = recv_ws_frames_until_close(cli, 4500, saw_ping, close_code, reason);
        sub.assert_true(thread_wait(th), "worker exited");
        sub.assert_true(saw_ping, "auto-ping frame emitted before idle timeout");
        sub.assert_true(got_close, "unanswered auto-ping still closes on idle timeout");
        sub.assert_bytes_eq(reason[..], "Idle timeout", "Close reason");
    };

    t.run("Active traffic peer is closed when max_lifetime_s expires") { sub =>
        var lis: i64 = -1;
        var cli: i64 = -1;
        var srv: i64 = -1;
        sub.assert_true(make_tcp_loopback_pair(lis, cli, srv), "loopback pair");
        defer {
            if cli > 0 { net::tcp_close(cli); }
            if lis > 0 { net::tcp_close(lis); }
        };

        let arg = WsSessionLoopArg { srv_fd: srv, idle_timeout_s: 10, max_lifetime_s: 1, send_pings: false };
        let th = thread_spawn(ws_session_loop_worker, arg);

        var tx_frame: u8[..64] = [];
        let mask: u8[4] = [0x12, 0x34, 0x56, 0x78];
        realtime::encode_ws_frame(tx_frame, rfc::WS_OPCODE_TEXT, "keep-busy", true, mask, true);
        let send_end = goose_core::add_sat_i64(clock_ns(), 1300000000);
        while clock_ns() < send_end {
            if net::tcp_send(cli, tx_frame[..]) <= 0 { break; }
            sleep_ms(120);
        }

        var saw_ping = false;
        var close_code: u16       = 0;
        var reason:     u8[..128] = [];
        let got_close = recv_ws_frames_until_close(cli, 3000, saw_ping, close_code, reason);
        sub.assert_true(thread_wait(th), "worker exited");
        sub.assert_true(got_close, "received max lifetime Close frame");
        sub.assert_eq(close_code, rfc::WS_STATUS_NORMAL, "Close code 1000");
        sub.assert_bytes_eq(reason[..], "Max lifetime reached", "Close reason");
    };
}

// ---- Alert #379: WebTransport Origin Header Count & Formatting -------------

fn make_wt_origin_policy(allowed: const u8[:]) -> security::CorsPolicy {
    var pol = security::CorsPolicy { reject_non_matching_origin: true, .. };
    var orig_slot: u8[..128] = [];
    let _ = orig_slot.try_set(allowed);
    let _ = pol.allowed_origins.try_push(orig_slot);
    return pol;
}

fn test_alert_379_webtransport_origin_validation(t: lit::T&) {
    t.run("Accepts single allowlisted Origin and rejects duplicates, missing, or multi-value") { sub =>
        let pol = make_wt_origin_policy("https://app.example.com");

        var req_ok = http::Request { .. };
        sub.assert_true(http::append_header(req_ok.headers, "Origin", "https://app.example.com"), "append ok");
        sub.assert_true(realtime::validate_webtransport_origin(req_ok, pol), "single allowlisted Origin passes");

        var req_lws = http::Request { .. };
        sub.assert_true(http::append_header(req_lws.headers, "origin", "  https://app.example.com\t "), "append LWS");
        sub.assert_true(realtime::validate_webtransport_origin(req_lws, pol), "case-insensitive Origin with LWS passes");

        var req_missing = http::Request { .. };
        sub.assert_false(realtime::validate_webtransport_origin(req_missing, pol), "missing Origin rejected");

        var req_dup_evil = http::Request { .. };
        sub.assert_true(http::append_header(req_dup_evil.headers, "Origin", "https://app.example.com"), "orig 1");
        sub.assert_true(http::append_header(req_dup_evil.headers, "Origin", "https://evil.example"), "orig 2");
        sub.assert_false(
            realtime::validate_webtransport_origin(req_dup_evil, pol),
            "allowlisted first Origin + second untrusted Origin rejected",
        );

        var req_dup_same = http::Request { .. };
        sub.assert_true(http::append_header(req_dup_same.headers, "Origin", "https://app.example.com"), "dup 1");
        sub.assert_true(http::append_header(req_dup_same.headers, "Origin", "https://app.example.com"), "dup 2");
        sub.assert_false(realtime::validate_webtransport_origin(req_dup_same, pol), "duplicate Origin rejected");

        var req_comma = http::Request { .. };
        sub.assert_true(
            http::append_header(req_comma.headers, "Origin", "https://app.example.com, https://evil.example"),
            "comma Origin",
        );
        sub.assert_false(realtime::validate_webtransport_origin(req_comma, pol), "comma-separated Origin rejected");

        var req_space = http::Request { .. };
        sub.assert_true(
            http::append_header(req_space.headers, "Origin", "https://app.example.com https://evil.example"),
            "space Origin",
        );
        sub.assert_false(realtime::validate_webtransport_origin(req_space, pol), "whitespace-separated Origin rejected");

        var req_untrusted = http::Request { .. };
        sub.assert_true(http::append_header(req_untrusted.headers, "Origin", "https://evil.example"), "evil Origin");
        sub.assert_false(realtime::validate_webtransport_origin(req_untrusted, pol), "untrusted Origin rejected");
    };
}

// ---- Alert #429: H3 QUIC Initial/Handshake Key Discard & DCID Lock ---------

fn append_pem_block(label: const u8[:], der: const u8[:], out: u8[>..]&) {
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

fn build_ed25519_pkcs8_pem(seed: const u8[32]&, out_pem: u8[>..]&) {
    out_pem.clear();
    var der: u8[..64] = [];
    assert(der.try_append("\x30\x2E\x02\x01\x00\x30\x05\x06\x03\x2B\x65\x70\x04\x22\x04\x20"));
    assert(der.try_append(seed[..]));
    append_pem_block("PRIVATE KEY", der[..], out_pem);
}

fn install_srv_tls_secrets(srv_tls: tls::QuicTlsServer&, srv_conn: quic::QuicConnection&) {
    var sec = tls::QuicTlsSecrets { .. };
    while tls::quic_tls_server_take_secrets(srv_tls, sec) {
        if sec.has_read {
            assert(quic::install_tls_secret(srv_conn, sec.level, true, sec.read_secret[..], sec.cipher_suite));
        }
        if sec.has_write {
            assert(quic::install_tls_secret(srv_conn, sec.level, false, sec.write_secret[..], sec.cipher_suite));
        }
    }
}

fn seal_test_quic_pkt(
    space: const quic::PnSpaceState&,
    htype: quic::QuicHeaderType,
    dcid:  const u8[:],
    scid:  const u8[:],
    pn:    u64,
    plain: const u8[:],
    out:   u8[>..]&,
) -> bool {
    var hdr = quic::QuicHeader {
        header_type:   htype,
        version:       rfc::QUIC_VERSION_1,
        packet_number: pn,
        ..
    };
    guard hdr.dcid.try_set(dcid) else { return false; }
    if htype != quic::QuicHeaderType.OneRtt {
        guard hdr.scid.try_set(scid) else { return false; }
    }
    return quic::seal_packet(space, hdr, 2, plain, out);
}

fn test_alert_429_h3_quic_initial_key_discard(t: lit::T&) {
    t.run("Discards Initial keys on Handshake install and ignores spoofed Initial CRYPTO/CLOSE/SCID") { sub =>
        let seed: u8[32] = [0x42; 32];
        var cert_der: u8[..2048] = [];
        sub.assert_true(tls::build_test_ed25519_cert_der(seed, "localhost", "localhost", "127.0.0.1", cert_der), "cert");
        var cert_pem: u8[>..] = [];
        append_pem_block("CERTIFICATE", cert_der[..], cert_pem);
        var key_pem: u8[>..] = [];
        build_ed25519_pkcs8_pem(seed, key_pem);

        let odcid:    u8[8] = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        let cli_scid: u8[8] = [0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18];
        let srv_scid: u8[8] = [0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28];
        let atk_scid: u8[8] = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x11];

        var tp = quic::QuicTransportParams {
            max_idle_timeout:                    30000,
            max_udp_payload_size:                1500,
            initial_max_data:                    65536,
            initial_max_stream_data_bidi_local:  65536,
            initial_max_stream_data_bidi_remote: 65536,
            initial_max_stream_data_uni:         16384,
            initial_max_streams_bidi:            16,
            initial_max_streams_uni:             16,
            active_connection_id_limit:          4,
            ..
        };
        sub.assert_true(tp.initial_source_connection_id.try_set(cli_scid[..]), "tp scid");
        var tp_wire: u8[..256] = [];
        sub.assert_true(quic::encode_transport_params(tp, false, tp_wire), "encode tp");

        var st = client_internal::H3QuicHopState { .. };
        st.conn = quic::new_client_connection(odcid[..], cli_scid[..]);
        sub.assert_true(quic::install_initial_keys(st.conn, odcid[..]), "install cli initial");
        sub.assert_true(st.last_init_pkt.try_set("client-init-cache"), "seed last_init_pkt");
        st.tls_cli = tls::quic_tls_client_open("localhost", "\x02h3", tp_wire[..], cert_pem[..]);
        defer tls::quic_tls_client_close(st.tls_cli);
        sub.assert_eq(tls::quic_tls_client_start(st.tls_cli), tls::QuicTlsStatus.Ok, "cli tls start");

        var ch_bytes: u8[>..] = [];
        sub.assert_gt(tls::quic_tls_client_drain_crypto(st.tls_cli, tls::QuicTlsLevel.Initial, ch_bytes), 0, "drain CH");

        var srv_tp_wire: u8[..256] = [];
        var srv_tp = tp;
        srv_tp.initial_source_connection_id.clear();
        sub.assert_true(srv_tp.initial_source_connection_id.try_set(srv_scid[..]), "srv tp scid");
        sub.assert_true(srv_tp.original_destination_connection_id.try_set(odcid[..]), "srv tp odcid");
        sub.assert_true(quic::encode_transport_params(srv_tp, true, srv_tp_wire), "encode srv tp");

        var srv_tls = tls::quic_tls_server_open("\x02h3", srv_tp_wire[..], false);
        defer tls::quic_tls_server_close(srv_tls);
        sub.assert_eq(
            tls::quic_tls_server_provide_crypto(srv_tls, tls::QuicTlsLevel.Initial, ch_bytes[..]),
            tls::QuicTlsStatus.NeedSniCredentials,
            "srv needs creds",
        );
        sub.assert_eq(
            tls::quic_tls_server_set_credentials_pem(srv_tls, cert_pem[..], key_pem[..]),
            tls::QuicTlsStatus.Ok,
            "srv set creds",
        );

        var srv_conn = quic::new_server_connection(srv_scid[..]);
        sub.assert_true(quic::install_initial_keys(srv_conn, odcid[..]), "install srv initial");
        install_srv_tls_secrets(srv_tls, srv_conn);

        var atk_conn = quic::new_server_connection(atk_scid[..]);
        sub.assert_true(quic::install_initial_keys(atk_conn, odcid[..]), "install attacker initial");

        var sh_crypto: u8[>..] = [];
        var hs_crypto: u8[>..] = [];
        sub.assert_gt(tls::quic_tls_server_drain_crypto(srv_tls, tls::QuicTlsLevel.Initial, sh_crypto), 0, "SH");
        sub.assert_gt(tls::quic_tls_server_drain_crypto(srv_tls, tls::QuicTlsLevel.Handshake, hs_crypto), 0, "HS");

        var sh_plain: u8[..1200] = [];
        sub.assert_true(quic::encode_crypto_frame(0, sh_crypto[..], sh_plain), "SH frame");
        var sh_pkt: u8[>..] = [];
        sub.assert_true(
            seal_test_quic_pkt(
                srv_conn.tx_initial_space, quic::QuicHeaderType.Initial, cli_scid[..], srv_scid[..], 0, sh_plain[..], sh_pkt,
            ),
            "seal SH pkt",
        );

        var resp_buf:   u8[>..] = [];
        var out_body:   u8[>..] = [];
        var hrr_crypto: u8[>..] = [];
        sub.assert_true(
            client_internal::h3_quic_feed_datagram(st, resp_buf, out_body, hrr_crypto, sh_pkt[..], 1000),
            "feed SH Initial",
        );
        sub.assert_true(st.client_dcid_locked, "client_dcid_locked set after authentic Initial");
        sub.assert_bytes_eq(st.conn.dcid[..], srv_scid[..], "dcid bound to server SCID");
        sub.assert_true(st.conn.handshake_space.keys_installed, "Handshake RX keys installed");
        sub.assert_false(st.conn.initial_space.keys_installed, "Initial RX keys discarded after HS install");
        sub.assert_false(st.conn.tx_initial_space.keys_installed, "Initial TX keys discarded after HS install");
        sub.assert_eq(st.last_init_pkt.len, 0, "last_init_pkt wiped on Initial key discard");

        // Attacker injects Initial CRYPTO garbage with spoofed SCID: must be ignored cleanly.
        var bad_plain: u8[..128] = [];
        sub.assert_true(quic::encode_crypto_frame(0, "\xFF\xFF\x00\x04\xDE\xAD\xBE\xEF", bad_plain), "bad CRYPTO");
        var bad_pkt: u8[>..] = [];
        sub.assert_true(
            seal_test_quic_pkt(
                atk_conn.tx_initial_space, quic::QuicHeaderType.Initial, cli_scid[..], atk_scid[..], 1, bad_plain[..], bad_pkt,
            ),
            "seal bad initial pkt",
        );
        sub.assert_true(
            client_internal::h3_quic_feed_datagram(st, resp_buf, out_body, hrr_crypto, bad_pkt[..], 2000),
            "spoofed Initial CRYPTO ignored without protocol_error",
        );
        sub.assert_false(st.protocol_error, "protocol_error remains false");
        sub.assert_false(st.peer_closed, "peer_closed remains false");
        sub.assert_bytes_eq(st.conn.dcid[..], srv_scid[..], "dcid cannot be overwritten by spoofed Initial");

        // Attacker injects Initial CONNECTION_CLOSE: must be ignored cleanly.
        var cc_plain: u8[..128] = [];
        sub.assert_true(quic::encode_connection_close_frame(0, 0, "spoof-close", cc_plain), "bad CC");
        var cc_pkt: u8[>..] = [];
        sub.assert_true(
            seal_test_quic_pkt(
                atk_conn.tx_initial_space, quic::QuicHeaderType.Initial, cli_scid[..], atk_scid[..], 2, cc_plain[..], cc_pkt,
            ),
            "seal spoof cc pkt",
        );
        sub.assert_true(
            client_internal::h3_quic_feed_datagram(st, resp_buf, out_body, hrr_crypto, cc_pkt[..], 3000),
            "spoofed Initial CONNECTION_CLOSE ignored",
        );
        sub.assert_false(st.peer_closed, "peer_closed not triggered by spoofed Initial");

        // Coalesced [discarded Initial, valid Server Handshake]: skips discarded Initial and finishes TLS.
        var hs_plain: u8[..4096] = [];
        sub.assert_true(quic::encode_crypto_frame(0, hs_crypto[..], hs_plain), "HS frame");
        var hs_pkt: u8[>..] = [];
        sub.assert_true(
            seal_test_quic_pkt(
                srv_conn.tx_handshake_space, quic::QuicHeaderType.Handshake, cli_scid[..], srv_scid[..], 0, hs_plain[..], hs_pkt,
            ),
            "seal hs pkt",
        );
        var coalesced: u8[>..] = [];
        coalesced.append(bad_pkt[..]);
        coalesced.append(hs_pkt[..]);
        sub.assert_true(
            client_internal::h3_quic_feed_datagram(st, resp_buf, out_body, hrr_crypto, coalesced[..], 4000),
            "coalesced discarded Initial + valid Handshake succeeds",
        );
        sub.assert_true(st.tls_established, "TLS established after skipping discarded Initial");
        sub.assert_false(st.protocol_error, "no protocol_error after coalesced HS");
        sub.assert_true(st.conn.tx_handshake_space.keys_installed, "TX HS keys retained until Client Finished sent");

        // Coalesced [OneRtt ping] arriving before Client Finished is drained must NOT wipe TX HS keys prematurely.
        var ping_plain:  u8[..16] = [0x01, 0x00, 0x00, 0x00];
        var one_rtt_pkt: u8[>..]  = [];
        sub.assert_true(
            seal_test_quic_pkt(
                srv_conn.tx_app_space, quic::QuicHeaderType.OneRtt, cli_scid[..], srv_scid[..], 0, ping_plain[..], one_rtt_pkt,
            ),
            "seal 1-RTT pkt",
        );
        sub.assert_true(
            client_internal::h3_quic_feed_datagram(st, resp_buf, out_body, hrr_crypto, one_rtt_pkt[..], 4500),
            "1-RTT packet accepted while TX HS keys retained for Finished",
        );
        sub.assert_true(st.conn.tx_handshake_space.keys_installed, "TX HS keys still installed for Finished");

        // Now discard Handshake keys as h3_quic_run_handshake does after sending Client Finished.
        client_internal::h3_quic_discard_handshake_keys(st);
        sub.assert_false(st.conn.handshake_space.keys_installed, "Handshake RX keys discarded");
        sub.assert_false(st.conn.tx_handshake_space.keys_installed, "Handshake TX keys discarded");

        // Spoofed Handshake packet in 1-RTT phase must be ignored cleanly.
        var atk_hs_plain: u8[..128] = [];
        sub.assert_true(quic::encode_connection_close_frame(0, 0, "hs-spoof", atk_hs_plain), "HS spoof CC");
        var atk_hs_pkt: u8[>..] = [];
        sub.assert_true(
            seal_test_quic_pkt(
                srv_conn.tx_handshake_space, quic::QuicHeaderType.Handshake, cli_scid[..], srv_scid[..], 1, atk_hs_plain[..], atk_hs_pkt,
            ),
            "seal atk hs pkt",
        );
        sub.assert_true(
            client_internal::h3_quic_feed_datagram(st, resp_buf, out_body, hrr_crypto, atk_hs_pkt[..], 5000),
            "post-handshake spoofed Handshake packet ignored",
        );
        sub.assert_false(st.peer_closed, "peer_closed remains false after post-handshake spoof");
        quic::zeroize_connection_secrets(st.conn);
        quic::zeroize_connection_secrets(srv_conn);
        quic::zeroize_connection_secrets(atk_conn);
    };
}

// ---- Alert #430: open_h1_response_stream Chunked Request Framing -----------

thread_fn h1_chunked_echo_worker(lis_fd: i64) {
    let fd = net::tcp_accept(lis_fd, 4000);
    guard fd > 0 else { return; }
    defer net::tcp_close(fd);

    var req_buf: u8[..16384] = [];
    var chunk:   u8[..4096]  = [];
    for _ in 50 {
        chunk.clear();
        let nr = net::tcp_recv(fd, chunk, 4096, 50);
        if nr == -2 {
            if goose_core::contains(req_buf[..], "0\r\n\r\n") { break; }
            continue;
        }
        if nr <= 0 { break; }
        let _ = req_buf.try_append(chunk[..nr]);
        if goose_core::contains(req_buf[..], "0\r\n\r\n") { break; }
    }

    var resp: u8[>..] = [];
    resp.append("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: ");
    req_buf.len.format_i64_dec(resp);
    resp.append("\r\n\r\n");
    resp.append(req_buf[..]);
    let _ = net::tcp_send(fd, resp[..]);
}

fn run_h1_chunked_stream_roundtrip(
    req:     const http::Request&,
    raw_out: u8[>..]&,
) -> http::Error {
    let lis = net::tcp_listen("127.0.0.1", 0, 8);
    guard lis > 0 else { return http::make_error(500, "test", "listen failed"); }
    defer net::tcp_close(lis);
    let port = net::tcp_getsockname_port(lis);
    let th = thread_spawn(h1_chunked_echo_worker, lis);

    var url_buf: u8[..128] = [];
    format(url_buf, "http://127.0.0.1:", port, "/upload");
    let url_val, _ = url::parse(url_buf[..]);

    let cli = net::tcp_connect("127.0.0.1", port, 2000);
    guard cli > 0 else { let _ = thread_wait(th); return http::make_error(500, "test", "connect failed"); }
    var conn = net::PooledConnection { transport: net::Transport.Tcp { fd: cli }, .. };
    defer conn.transport.close();

    var req_copy = copy(req);
    let _ = req_copy.url.try_set(url_buf[..]);
    let signal = client::AbortSignal { .. };
    var out_stream = client::ResponseStream { .. };
    let err = client_internal::open_h1_response_stream(conn, req_copy, url_val, 3000, signal, out_stream);
    if !http::ok(err) {
        let _ = thread_wait(th);
        return err;
    }

    raw_out.clear();
    var dst: u8[4096] = [0; 4096];
    let n_buf = client_internal::stream_drain_decoded_buf(out_stream, dst[..]);
    if n_buf > 0 { raw_out.append(dst[..n_buf]); }
    for _ in 16 {
        let n, st_r = client_internal::read_h1_fixed_chunk(conn, out_stream, dst[..], signal);
        if n > 0 { raw_out.append(dst[..n]); }
        if st_r != client::ResponseStreamReadStatus.Data { break; }
    }
    let _ = thread_wait(th);
    return err;
}

fn test_alert_430_h1_response_stream_chunked(t: lit::T&) {
    t.run("Encodes Transfer-Encoding: chunked body and empty terminating chunk cleanly") { sub =>
        var req1 = http::Request { method: "POST", .. };
        sub.assert_true(http::append_header(req1.headers, "Transfer-Encoding", "chunked"), "add TE");
        req1.body.append("hello");
        var wire1: u8[>..] = [];
        let err1 = run_h1_chunked_stream_roundtrip(req1, wire1);
        sub.assert_true(http::ok(err1), "unchunked body with TE: chunked succeeds");
        sub.assert_true(goose_core::contains(wire1[..], "Transfer-Encoding: chunked\r\n"), "TE header preserved");
        sub.assert_false(goose_core::contains(wire1[..], "Content-Length:"), "Content-Length suppressed");
        sub.assert_true(goose_core::ends_with(wire1[..], "\r\n\r\n5\r\nhello\r\n0\r\n\r\n"), "body chunked on wire");

        var req2 = http::Request { method: "POST", .. };
        sub.assert_true(http::append_header(req2.headers, "Transfer-Encoding", "chunked"), "add TE empty");
        var wire2: u8[>..] = [];
        let err2 = run_h1_chunked_stream_roundtrip(req2, wire2);
        sub.assert_true(http::ok(err2), "empty body with TE: chunked succeeds");
        sub.assert_true(goose_core::ends_with(wire2[..], "\r\n\r\n0\r\n\r\n"), "empty body sends 0\\r\\n\\r\\n terminator");

        var req3 = http::Request { method: "POST", body_prechunked: true, .. };
        sub.assert_true(http::append_header(req3.headers, "Transfer-Encoding", "chunked"), "add TE prechunked");
        req3.body.append("3\r\nabc\r\n0\r\n\r\n");
        var wire3: u8[>..] = [];
        let err3 = run_h1_chunked_stream_roundtrip(req3, wire3);
        sub.assert_true(http::ok(err3), "prechunked body succeeds");
        sub.assert_true(goose_core::ends_with(wire3[..], "\r\n\r\n3\r\nabc\r\n0\r\n\r\n"), "prechunked sent verbatim");
    };

    t.run("Rejects invalid, duplicate, CL+TE, and empty prechunked Transfer-Encoding requests") { sub =>
        let dummy_url, _ = url::parse("http://127.0.0.1:8080/upload");
        let sig = client::AbortSignal { .. };
        var conn = net::PooledConnection { .. };
        var out_s = client::ResponseStream { .. };

        var req_dup = http::Request { method: "POST", .. };
        sub.assert_true(http::append_header(req_dup.headers, "Transfer-Encoding", "gzip"), "TE 1");
        sub.assert_true(http::append_header(req_dup.headers, "Transfer-Encoding", "chunked"), "TE 2");
        req_dup.body.append("abc");
        let err_dup = client_internal::open_h1_response_stream(conn, req_dup, dummy_url, 1000, sig, out_s);
        sub.assert_false(http::ok(err_dup), "duplicate Transfer-Encoding rejected");
        sub.assert_eq(err_dup.code, rfc::STATUS_BAD_REQUEST, "duplicate TE returns 400");

        var req_non_chunked = http::Request { method: "POST", .. };
        sub.assert_true(http::append_header(req_non_chunked.headers, "Transfer-Encoding", "gzip"), "TE gzip");
        req_non_chunked.body.append("abc");
        let err_nc = client_internal::open_h1_response_stream(conn, req_non_chunked, dummy_url, 1000, sig, out_s);
        sub.assert_false(http::ok(err_nc), "TE without final chunked rejected");

        var req_empty_pre = http::Request { method: "POST", body_prechunked: true, .. };
        sub.assert_true(http::append_header(req_empty_pre.headers, "Transfer-Encoding", "chunked"), "TE pre");
        let err_ep = client_internal::open_h1_response_stream(conn, req_empty_pre, dummy_url, 1000, sig, out_s);
        sub.assert_false(http::ok(err_ep), "empty prechunked body rejected");

        var req_cl_te = http::Request { method: "POST", .. };
        sub.assert_true(http::append_header(req_cl_te.headers, "Transfer-Encoding", "chunked"), "TE");
        sub.assert_true(http::append_header(req_cl_te.headers, "Content-Length", "3"), "CL");
        req_cl_te.body.append("abc");
        let err_cl_te = client_internal::open_h1_response_stream(conn, req_cl_te, dummy_url, 1000, sig, out_s);
        sub.assert_false(http::ok(err_cl_te), "TE + Content-Length co-presence rejected");
    };
}

fn main() {
    let _ = net::tcp_init();
    var runner = lit::new_runner("Client & Realtime Security Scan Regression Suite", lit::Verbosity.Verbose);

    lit::run_case(runner, "#378 WS session idle/lifetime/auto-ping timers", test_alert_378_ws_session_timers);
    lit::run_case(runner, "#379 WebTransport strict single Origin validation", test_alert_379_webtransport_origin_validation);
    lit::run_case(runner, "#429 H3 QUIC Initial/Handshake key discard & DCID lock", test_alert_429_h3_quic_initial_key_discard);
    lit::run_case(runner, "#430 open_h1_response_stream chunked request framing", test_alert_430_h1_response_stream_chunked);

    let ok = lit::finish(runner);
    assert(ok);
}

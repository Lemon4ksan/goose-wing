// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Dedicated HTTP/3 & QUIC UDP Server for goose-wing E2E Verification.
// Conforms to RFC 9000 (QUIC Transport, Flow Control, Connection Migration),
// RFC 9001 (TLS 1.3 QUIC Protection), RFC 9114 (HTTP/3), RFC 9204 (QPACK),
// and RFC 9369 (QUIC v2).
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../..";
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace core = wing_core;
namespace http = wing_http;
namespace net = wing_net;
namespace quic = wing_quic;
namespace rfc = wing_rfc;
namespace server = wing_server;
namespace tls = wing_tls;

// RFC 9000 Section 19: Frame types used for flow-control streaming and path validation.
const QUIC_FRAME_PATH_CHALLENGE: u8  = 0x1A;
const QUIC_FRAME_PATH_RESPONSE:  u8  = 0x1B;
const STREAM_TOTAL_BYTES:        i64 = 2 * 1024 * 1024;
const STREAM_CHUNK_BYTES:        i64 = 32768;
const STREAM_NUM_CHUNKS:         i64 = 64;
const STREAM_INIT_CONN_WIN:      u64 = 16384;
const STREAM_INIT_STRM_WIN:      u64 = 8192;
const H3_SERVER_TIMER_STEP_NS:   u64 = 10000000;

struct H3MigrationSession {
    initialized: bool                       = false,
    rng_seed:    u64                        = 0xC0FFEE123456789A,
    mgr:         quic::QuicMigrationManager = quic::QuicMigrationManager { .. },
}

fn append_pem_block(label: const u8[:], der: const u8[:], out: u8[>..]&) {
    out.append("-----BEGIN ");
    out.append(label);
    out.append("-----\n");
    var b64: u8[>..] = [];
    core::base64_encode(der, b64);
    var pos: i64 = 0;
    while pos < b64.len {
        let end = min(goose_core::add_sat_i64(pos, 64), b64.len);
        out.append(b64[pos..end]);
        out.push('\n');
        pos = end;
    }
    out.append("-----END ");
    out.append(label);
    out.append("-----\n");
}

fn configure_self_signed_ed25519_creds(ep: server::H3ServerEndpoint&) -> bool {
    var seed: u8[32] = [0x71; 32];
    defer core::secure_zeroize_32(seed);
    var cert_der: u8[..2048] = [];
    guard tls::build_test_ed25519_cert_der(
        seed, "localhost", "localhost", "127.0.0.1", cert_der,
    ) else {
        return false;
    }
    var cert_pem: u8[>..] = [];
    append_pem_block("CERTIFICATE", cert_der[..], cert_pem);

    var pk8: u8[..64] = [];
    defer core::secure_zeroize_slice(pk8[..]);
    guard pk8.try_append("\x30\x2E\x02\x01\x00\x30\x05\x06\x03\x2B\x65\x70\x04\x22\x04\x20")
        && pk8.try_append(seed[..]) else {
        return false;
    }
    var key_pem: u8[>..] = [];
    defer core::secure_zeroize_slice(key_pem[..]);
    append_pem_block("PRIVATE KEY", pk8[..], key_pem);
    return server::set_h3_endpoint_credentials_pem(ep, cert_pem[..], key_pem[..]);
}

fn fill_deterministic_chunk(buf: u8[:], seed: u64) {
    var st: u64 = seed ^ 0x9E3779B97F4A7C15;
    for i in buf.len {
        let v = goose_core::splitmix64(st);
        buf[i] = (v & 0xFF) as u8;
    }
}

fn send_stream_chunk_datagram(
    sock:      i64,
    peer_ip:   const u8[:],
    peer_port: u16,
    seq_no:    u64,
    wire:      const u8[:],
) -> bool {
    var pkt: u8[..1200] = [];
    guard pkt.try_append("H3ST") else { return false; }
    pkt.append_u32_be((seq_no & 0xFFFFFFFF) as u32);
    guard pkt.try_append(wire) else { return false; }
    return net::udp_sendto_dual(sock, pkt[..], peer_ip, peer_port) > 0;
}

fn drain_h3_stream_to_udp(
    sock:      i64,
    peer_ip:   const u8[:],
    peer_port: u16,
    stream:    server::ResponseStream&,
    seq_no:    u64&,
) -> bool {
    var wire: u8[1152] = [0; 1152];
    for _ in 64 {
        let n = server::stream_drain_wire(stream, wire[..]);
        if n <= 0 { return true; }
        guard send_stream_chunk_datagram(sock, peer_ip, peer_port, seq_no, wire[..n]) else { return false; }
        seq_no = goose_core::add_sat_u64(seq_no, 1);
    }
    return true;
}

// Parses RFC 9000 MAX_DATA (0x10) and MAX_STREAM_DATA (0x11) wire updates into `stream`.
//
// Example:
//   frame = [0x10, 0x80, 0x01, 0x00, 0x00, 0x11, 0x04, 0x80, 0x00, 0x80, 0x00]
//   returns: true, stream window credits updated
fn apply_quic_credit_datagram(frame: const u8[:], stream: server::ResponseStream&) -> bool {
    var off:        u64 = 0;
    var max_conn:   u64 = 0;
    var max_stream: u64 = 0;
    var saw_any = false;
    let frame_len = frame.len as u64;
    while off < frame_len {
        let ftype, o1, ok1 = rfc::decode_varint(frame, off);
        guard ok1 else { break; }
        if ftype == rfc::QUIC_FRAME_MAX_DATA {
            let val, o2, ok2 = rfc::decode_varint(frame, o1);
            guard ok2 else { return false; }
            max_conn = val;
            saw_any = true;
            off = o2;
            continue;
        }
        if ftype == rfc::QUIC_FRAME_MAX_STREAM_DATA {
            let _, o2, ok2 = rfc::decode_varint(frame, o1);
            let val, o3, ok3 = rfc::decode_varint(frame, o2);
            guard ok2 && ok3 else { return false; }
            max_stream = val;
            saw_any = true;
            off = o3;
            continue;
        }
        break;
    }
    if saw_any {
        server::stream_on_quic_max_data(stream, max_conn, max_stream);
    }
    return saw_any;
}

fn await_quic_window_update(
    sock:      i64,
    peer_ip:   const u8[:],
    peer_port: u16,
    stream:    server::ResponseStream&,
) -> bool {
    let blk: u8[5] = ['H', '3', 'B', 'K', 0x15];
    let _ = net::udp_sendto_dual(sock, blk[..], peer_ip, peer_port);

    var rx:   u8[256] = [0; 256];
    var p_ip: u32     = 0;
    var p_pt: u16     = 0;
    for _ in 8 {
        let n = net::udp_recvfrom(sock, rx[..], 500, p_ip, p_pt);
        if n <= 0 { continue; }
        if apply_quic_credit_datagram(rx[..n], stream) {
            return true;
        }
    }
    return false;
}

fn pump_stream_chunk(
    sock:      i64,
    peer_ip:   const u8[:],
    peer_port: u16,
    stream:    server::ResponseStream&,
    chunk_buf: const u8[:],
    seq_no:    u64&,
    bp_hits:   u64&,
) -> bool {
    var off: i64 = 0;
    while off < chunk_buf.len {
        let written, st = server::stream_write(stream, chunk_buf[off..]);
        off = goose_core::add_sat_i64(off, written);
        guard drain_h3_stream_to_udp(sock, peer_ip, peer_port, stream, seq_no) else { return false; }
        if st == server::StreamWriteStatus.WouldBlock {
            bp_hits = goose_core::add_sat_u64(bp_hits, 1);
            guard await_quic_window_update(sock, peer_ip, peer_port, stream) else { return false; }
            continue;
        }
        guard st == server::StreamWriteStatus.Ok else { return false; }
    }
    return true;
}

fn send_2mb_h3_stream(sock: i64, peer_ip: const u8[:], peer_port: u16) {
    var stream = server::make_http3_response_stream(4, STREAM_INIT_CONN_WIN, STREAM_INIT_STRM_WIN);
    var res = http::Response { status_code: rfc::STATUS_OK, .. };
    http::set_header(res, rfc::HEADER_CONTENT_TYPE, "application/octet-stream");
    guard server::stream_begin(stream, res) == server::StreamWriteStatus.Ok else { return; }

    var hasher = core::Sha256Ctx { .. };
    var chunk_buf: u8[32768] = [0; 32768];
    var seq_no:    u64       = 0;
    var bp_hits:   u64       = 0;

    for idx in STREAM_NUM_CHUNKS {
        let seed_idx = goose_core::add_sat_u64(idx as u64, 1);
        fill_deterministic_chunk(chunk_buf[..], seed_idx);
        core::sha256_update(hasher, chunk_buf[..]);
        guard pump_stream_chunk(sock, peer_ip, peer_port, stream, chunk_buf[..], seq_no, bp_hits) else {
            return;
        }
    }
    let _ = server::stream_end(stream);
    let _ = drain_h3_stream_to_udp(sock, peer_ip, peer_port, stream, seq_no);

    let digest = core::sha256_final(hasher);
    var done_pkt: u8[..64] = [];
    guard done_pkt.try_append("H3DN") else { return; }
    done_pkt.append_u32_be((seq_no & 0xFFFFFFFF) as u32);
    done_pkt.append_u32_be((bp_hits & 0xFFFFFFFF) as u32);
    guard done_pkt.try_append(digest[..]) else { return; }
    let _ = net::udp_sendto_dual(sock, done_pkt[..], peer_ip, peer_port);
}

fn send_path_challenge_for_new_addr(
    sock:      i64,
    peer_ip:   const u8[:],
    peer_port: u16,
    mig:       H3MigrationSession&,
    cand_addr: const quic::QuicEndpointAddr&,
    dgram_len: u64,
) {
    if quic::addr_eq(mig.mgr.active_path.remote_addr, cand_addr) {
        let _ = net::udp_sendto_dual(sock, "MIG_SAME_PATH", peer_ip, peer_port);
        return;
    }
    let tok, ok_tok = quic::generate_path_challenge_token();
    guard ok_tok else { return; }
    quic::start_probing(mig.mgr, cand_addr, tok);
    mig.mgr.probing_path.bytes_received = dgram_len;
    guard quic::can_send(mig.mgr.probing_path, 9) else { return; }
    var chall: u8[9] = [0; 9];
    chall[0] = QUIC_FRAME_PATH_CHALLENGE;
    core::ct_copy_bytes(chall[1..9], tok[..]);
    mig.mgr.probing_path.bytes_sent = 9;
    let _ = net::udp_sendto_dual(sock, chall[..], peer_ip, peer_port);
}

fn handle_migration_probe(
    sock:      i64,
    peer_ip:   const u8[:],
    peer_port: u16,
    mig:       H3MigrationSession&,
    datagram:  const u8[:],
) -> bool {
    let cand_addr = quic::new_endpoint_addr(peer_ip, peer_port);
    if datagram.len >= 12 && datagram[..12] == "MIG_REGISTER" {
        mig.mgr = quic::new_migration_manager(cand_addr);
        mig.initialized = true;
        let _ = net::udp_sendto_dual(sock, "MIG_REGISTERED", peer_ip, peer_port);
        return true;
    }
    if mig.initialized && datagram.len >= 9 && datagram[0] == QUIC_FRAME_PATH_RESPONSE {
        let ok_resp = quic::on_path_response(mig.mgr, datagram[1..9]) && quic::complete(mig.mgr);
        if ok_resp {
            var ack: u8[..32] = [];
            let _ = ack.try_append("MIG_OK:");
            goose_core::format_u64_dec(mig.mgr.active_path.remote_addr.port, ack);
            let _ = net::udp_sendto_dual(sock, ack[..], peer_ip, peer_port);
        } else {
            let _ = net::udp_sendto_dual(sock, "MIG_REJECT", peer_ip, peer_port);
        }
        return true;
    }
    if datagram.len >= 9 && datagram[..9] == "MIG_PROBE" && mig.initialized {
        send_path_challenge_for_new_addr(sock, peer_ip, peer_port, mig, cand_addr, datagram.len as u64);
        return true;
    }
    return false;
}

fn drain_quic_tx(sock: i64, ep: server::H3ServerEndpoint&, now_ns: u64) {
    guard ep.quic_ep.slot_idx >= 0 else { return; }
    var tx_pkt:  u8[..1500] = [];
    var tx_ip:   u8[..64]   = [];
    var tx_port: u16        = 0;
    for _ in 64 {
        guard quic::quic_server_poll_transmit(ep.quic_ep, now_ns, tx_pkt, tx_ip, tx_port) else { break; }
        if tx_pkt.len > 0 && tx_ip.len > 0 && tx_port > 0 {
            let _ = net::udp_sendto_dual(sock, tx_pkt[..], tx_ip[..], tx_port);
        }
    }
}

fn dispatch_incoming_datagram(
    sock:              i64,
    server:            server::HttpServer&,
    ep:                server::H3ServerEndpoint&,
    mig:               H3MigrationSession&,
    datagram:          const u8[:],
    peer_ip:           const u8[:],
    peer_port:         u16,
    enable_test_hooks: bool,
    now_ns:            u64,
    out_wire:          u8[..2048]&,
) -> bool {
    if datagram.len >= 8 && datagram[..8] == "SHUTDOWN" {
        let _ = net::udp_sendto_dual(sock, "BYE", peer_ip, peer_port);
        return false;
    }
    if enable_test_hooks && datagram.len >= 15 && datagram[..15] == "H3_STREAM_2MB\r\n" {
        send_2mb_h3_stream(sock, peer_ip, peer_port);
        return true;
    }
    if enable_test_hooks && handle_migration_probe(sock, peer_ip, peer_port, mig, datagram) {
        return true;
    }

    var dst_ip:   u8[..64] = [];
    var dst_port: u16      = 0;
    if server::handle_h3_quic_datagram_peer(
        server, ep, peer_ip, peer_port, datagram, now_ns, out_wire, dst_ip, dst_port,
    ) {
        if dst_ip.len > 0 && dst_port > 0 {
            let _ = net::udp_sendto_dual(sock, out_wire[..], dst_ip[..], dst_port);
        }
    }
    drain_quic_tx(sock, ep, now_ns);
    return true;
}

fn run_server_loop(
    sock:              i64,
    server:            server::HttpServer&,
    ep:                server::H3ServerEndpoint&,
    enable_test_hooks: bool,
) {
    var in_buf:      u8[65536]  = [0; 65536];
    var peer_ip_buf: u8[64]     = [0; 64];
    var out_wire:    u8[..2048] = [];
    var mig = H3MigrationSession { .. };
    var is_running = true;
    var last_timer_ns: u64 = 0;

    while is_running {
        let now_ns = core::as_nanos(core::monotonic_now());
        var got_any = false;
        for _ in 32 {
            var peer_ip_len: i32 = 0;
            var peer_port:   u16 = 0;
            let recvd = net::udp_recvfrom_dual(sock, in_buf[..], peer_ip_buf[..], peer_ip_len, peer_port);
            if recvd <= 0 || recvd > in_buf.len { break; }
            got_any = true;
            let p_ip = if peer_ip_len > 0 && peer_ip_len <= peer_ip_buf.len {
                peer_ip_buf[..peer_ip_len]
            } else {
                "127.0.0.1"
            };
            is_running = dispatch_incoming_datagram(
                sock,
                server,
                ep,
                mig,
                in_buf[..(recvd as i64)],
                p_ip,
                peer_port,
                enable_test_hooks,
                now_ns,
                out_wire,
            );
            if !is_running { break; }
        }
        if !is_running { break; }
        if ep.quic_ep.slot_idx >= 0 &&
            (last_timer_ns == 0 || goose_core::sub_sat_u64(now_ns, last_timer_ns) >= H3_SERVER_TIMER_STEP_NS) {
            last_timer_ns = now_ns;
            quic::quic_server_on_timeout(ep.quic_ep, now_ns);
            drain_quic_tx(sock, ep, now_ns);
        }
        if !got_any {
            core::sleep(core::Duration { nanos: 2000000 });
        }
    }
}

fn has_cli_flag(cli_args: u8[:][>..]&, flag: const u8[:]) -> bool {
    var i: i64 = 1;
    while i < cli_args.len {
        if cli_args[i] == flag {
            return true;
        }
        i = goose_core::add_sat_i64(i, 1);
    }
    return false;
}

fn main() {
    let cli_args = args();
    let enable_test_hooks = has_cli_flag(cli_args, "--enable-test-hooks");
    let port_env = net::get_env_port(0);
    let sock = net::udp_bind("0.0.0.0", port_env);
    guard sock > 0 else {
        print("ERROR_FAILED_TO_BIND\n");
        return;
    }
    defer net::tcp_close(sock);
    let _ = net::tcp_set_nonblocking(sock, true);

    let port = net::tcp_getsockname_port(sock);
    var server = server::new_http_server("0.0.0.0", port);
    server::add_static_get_route(server, "/", "text/plain", "Hello from goose-wing HTTP/3!", 1);
    server::add_static_get_route(
        server, "/api/info", "application/json", "{\"protocol\":\"h3\",\"engine\":\"goose-wing\"}", 2,
    );
    let _ = server::add_static_route(server.pipeline.router, "POST", "/echo", "text/plain", "H3_POST_ACK", 3);

    let settings = rfc::H3Settings {
        qpack_max_table_capacity: 4096,
        max_field_section_size:   65536,
        qpack_blocked_streams:    16,
        enable_connect_protocol:  1,
    };
    var ep = server::new_h3_server_endpoint(settings);
    defer server::close_h3_server_endpoint(ep);
    guard configure_self_signed_ed25519_creds(ep) else {
        print("ERROR_FAILED_TO_INIT_TLS_CREDS\n");
        return;
    }

    print("READY_PORT:", port, "\n");

    run_server_loop(sock, server, ep, enable_test_hooks);
}

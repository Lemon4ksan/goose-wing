// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Live encrypted QUIC v1/v2 + TLS 1.3 + HTTP/3 UDP probe and client driver
// for `tools/h3spec/runner.py` and `tools/netem_packetdrill/runner.py`.
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../..";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace core = wing_core;
namespace http = wing_http;
namespace http3 = wing_http3;
namespace net = wing_net;
namespace quic = wing_quic;
namespace rfc = wing_rfc;
namespace tls = wing_tls;

const H3_ALPN_WIRE:     const u8[:] = "\x02h3";
const PROBE_TIMER_NS:   u64         = 10000000;
const PROBE_SLEEP_NS:   i64         = 2000000;
const PROBE_TIMEOUT_NS: u64         = 12000000000;

struct ProbeClient {
    sock:            i64                = -1,
    ep:              quic::QuicEndpoint = quic::QuicEndpoint { .. },
    conn_id:         u64                = 0,
    host:            u8[..64]           = [],
    port:            u16                = 0,
    handshake_done:  bool               = false,
    closed:          bool               = false,
    close_err:       u64                = 0,
    ctrl_stream_id:  u64                = 0,
    has_ctrl_stream: bool               = false,
    srv_ctrl_rx:     u8[..2048]         = [],
    rx_stream_id:    u64                = 0,
    rx_buf:          u8[..65536]        = [],
    rx_fin:          bool               = false,
    rx_stream2_id:   u64                = 4,
    rx_buf2:         u8[..65536]        = [],
    rx_fin2:         bool               = false,
    last_timer_ns:   u64                = 0,
}

fn close_probe_client(c: ProbeClient&) {
    if c.ep.slot_idx >= 0 {
        if c.conn_id > 0 && !c.closed && c.sock > 0 {
            quic::quic_endpoint_close_conn(c.ep, c.conn_id, 0, "done");
            flush_probe_tx(c, core::as_nanos(core::monotonic_now()));
        }
        quic::quic_endpoint_close(c.ep);
        c.ep = quic::QuicEndpoint { .. };
    }
    if c.sock > 0 {
        net::tcp_close(c.sock);
        c.sock = -1;
    }
}

fn flush_probe_tx(c: ProbeClient&, now_ns: u64) {
    var pkt: u8[..1500] = [];
    var ip:  u8[..64]   = [];
    var pt:  u16        = 0;
    for _ in 64 {
        guard quic::quic_endpoint_poll_transmit(c.ep, now_ns, pkt, ip, pt) else { break; }
        if pkt.len > 0 {
            let _ = net::udp_sendto_dual(c.sock, pkt[..], c.host[..], c.port);
        }
    }
}

fn handle_probe_stream_readable(
    c:      ProbeClient&,
    sid:    u64,
    tmp_rx: u8[>..]&,
) {
    tmp_rx.clear();
    var fin = false;
    let nr = quic::quic_endpoint_stream_read(c.ep, c.conn_id, sid, tmp_rx, fin);
    guard nr >= 0 else { return; }
    if (sid & 0x03) == 3 {
        if tmp_rx.len > 0 && c.srv_ctrl_rx.len == 0 && tmp_rx[0] == 0x00 {
            let _ = c.srv_ctrl_rx.try_append(tmp_rx[..]);
        } else if tmp_rx.len > 0 && c.srv_ctrl_rx.len > 0 {
            let _ = c.srv_ctrl_rx.try_append(tmp_rx[..]);
        }
        return;
    }
    if sid == c.rx_stream_id {
        let _ = c.rx_buf.try_append(tmp_rx[..]);
        if fin { c.rx_fin = true; }
    } else if sid == c.rx_stream2_id {
        let _ = c.rx_buf2.try_append(tmp_rx[..]);
        if fin { c.rx_fin2 = true; }
    }
}

fn step_probe_io(c: ProbeClient&, now_ns: u64) -> bool {
    flush_probe_tx(c, now_ns);
    var in_buf:   u8[4096] = [0; 4096];
    var peer_buf: u8[64]   = [0; 64];
    var got_any = false;
    for _ in 32 {
        var ip_len: i32 = 0;
        var p_port: u16 = 0;
        let nr = net::udp_recvfrom_dual(c.sock, in_buf[..], peer_buf[..], ip_len, p_port);
        if nr <= 0 || nr > in_buf.len { break; }
        got_any = true;
        let p_ip = if ip_len > 0 && ip_len <= peer_buf.len { peer_buf[..ip_len] } else { c.host[..] };
        let _ = quic::quic_endpoint_feed_datagram(c.ep, in_buf[..nr], p_ip, p_port, now_ns);
    }

    var ev = quic::QuicEndpointEvent { .. };
    var tmp_rx: u8[>..] = [];
    for _ in 64 {
        guard quic::quic_endpoint_poll_event(c.ep, ev) else { break; }
        if ev.kind == quic::QuicEndpointEventKind.HandshakeComplete {
            c.handshake_done = true;
        } else if ev.kind == quic::QuicEndpointEventKind.ConnectionClosed {
            c.closed = true;
            c.close_err = ev.error_code;
        } else if ev.kind == quic::QuicEndpointEventKind.StreamReadable {
            handle_probe_stream_readable(c, ev.stream_id, tmp_rx);
        }
    }

    if c.last_timer_ns == 0 || goose_core::sub_sat_u64(now_ns, c.last_timer_ns) >= PROBE_TIMER_NS {
        c.last_timer_ns = now_ns;
        quic::quic_endpoint_on_timeout(c.ep, now_ns);
    }
    flush_probe_tx(c, now_ns);
    return got_any;
}

fn dial_h3_probe(host: const u8[:], port: u16, version: u32, c: ProbeClient&) -> bool {
    c = ProbeClient { port: port, .. };
    guard c.host.try_set(host) else { return false; }
    c.sock = net::udp_bind("0.0.0.0", 0);
    guard c.sock > 0 else { return false; }
    let _ = net::tcp_set_nonblocking(c.sock, true);

    var cfg = quic::QuicEndpointConfig {
        accept_incoming:   false,
        preferred_version: version,
        max_conns:         4,
        idle_timeout_ms:   10000,
        ..
    };
    let _ = cfg.alpn_wire.try_set(H3_ALPN_WIRE);
    var ep, ok_ep = quic::quic_endpoint_open(cfg);
    guard ok_ep else {
        close_probe_client(c);
        return false;
    }
    c.ep = ep;

    var tls_cfg = tls::ClientHandshakeConfig {
        use_system_roots:     false,
        insecure_skip_verify: true,
        verify_mode:          tls::QuicClientVerifyMode.InsecureSkipVerify,
        ..
    };
    let _ = tls_cfg.server_name.try_set("localhost");
    let _ = tls_cfg.alpn.try_set(H3_ALPN_WIRE);

    let start_ns = core::as_nanos(core::monotonic_now());
    let cid, ok_d = quic::quic_endpoint_dial(c.ep, host, port, H3_ALPN_WIRE, tls_cfg, start_ns);
    guard ok_d && cid > 0 else {
        close_probe_client(c);
        return false;
    }
    c.conn_id = cid;

    let dl = goose_core::add_sat_u64(start_ns, PROBE_TIMEOUT_NS);
    while core::as_nanos(core::monotonic_now()) < dl {
        let now_ns = core::as_nanos(core::monotonic_now());
        let got = step_probe_io(c, now_ns);
        if c.handshake_done { return true; }
        if c.closed { return false; }
        if !got { core::sleep(core::Duration { nanos: PROBE_SLEEP_NS }); }
    }
    return false;
}

fn open_client_ctrl_stream(c: ProbeClient&, first_payload: const u8[:]) -> bool {
    let sid, ok_s = quic::quic_endpoint_open_uni_stream(c.ep, c.conn_id);
    guard ok_s else { return false; }
    c.ctrl_stream_id = sid;
    c.has_ctrl_stream = true;
    var wire: u8[..256] = [];
    guard wire.try_push(0x00) && wire.try_append(first_payload) else { return false; }
    let _, ok_w = quic::quic_endpoint_stream_write(c.ep, c.conn_id, sid, wire[..], false);
    return ok_w;
}

fn wait_for_close_error(c: ProbeClient&, timeout_ns: u64) -> u64, bool {
    let dl = goose_core::add_sat_u64(core::as_nanos(core::monotonic_now()), timeout_ns);
    while core::as_nanos(core::monotonic_now()) < dl {
        let now_ns = core::as_nanos(core::monotonic_now());
        let got = step_probe_io(c, now_ns);
        if c.closed { return c.close_err, true; }
        if !got { core::sleep(core::Duration { nanos: PROBE_SLEEP_NS }); }
    }
    return 0, false;
}

fn wait_for_srv_ctrl_settings(c: ProbeClient&, timeout_ns: u64) -> bool {
    let dl = goose_core::add_sat_u64(core::as_nanos(core::monotonic_now()), timeout_ns);
    while core::as_nanos(core::monotonic_now()) < dl {
        let now_ns = core::as_nanos(core::monotonic_now());
        let got = step_probe_io(c, now_ns);
        if c.srv_ctrl_rx.len >= 3 && c.srv_ctrl_rx[0] == 0x00 && c.srv_ctrl_rx[1] == 0x04 {
            return true;
        }
        if c.closed { return false; }
        if !got { core::sleep(core::Duration { nanos: PROBE_SLEEP_NS }); }
    }
    return false;
}

fn encode_h3_request_headers(
    method:    const u8[:],
    path:      const u8[:],
    authority: const u8[:],
    out:       u8[..1024]&,
) -> bool {
    var qpack: u8[..512] = [];
    guard qpack.try_push(0x00) && qpack.try_push(0x00) else { return false; }
    if method == "POST" {
        guard qpack.try_push(0xD4) else { return false; }
    } else {
        guard qpack.try_push(0xD1) else { return false; }
    }
    guard qpack.try_push(0xD7) else { return false; }
    if path == "/" {
        guard qpack.try_push(0xC1) else { return false; }
    } else {
        guard qpack.try_push(0x51) && qpack.try_push(path.len as u8) && qpack.try_append(path) else {
            return false;
        }
    }
    guard qpack.try_push(0x50) && qpack.try_push(authority.len as u8) && qpack.try_append(authority) else {
        return false;
    }
    return http3::encode_headers_frame(out, qpack[..]);
}

// Decodes an HTTP/3 response stream (`HEADERS` + `DATA` frames) into status code and body bytes.
//
// Example:
//   raw = "\x01\x03\x00\x00\xd9\x00\x02ok"
//   returns: status = 200, out_body = "ok", ok = true
fn decode_h3_response_frames(raw: const u8[:], out_body: u8[..65536]&) -> i32, bool {
    out_body.clear();
    var qtable = http3::new_qpack_table(0, 0, 0);
    var status: i32 = 0;
    var off:    i64 = 0;
    while off < raw.len {
        let fh, ok_h = http3::parse_frame_header(raw, off as u64);
        guard ok_h else { return 0, false; }
        let p_start = goose_core::add_sat_i64(off, fh.header_len as i64);
        let p_end = goose_core::add_sat_i64(p_start, fh.payload_len as i64);
        guard p_start >= off && p_end >= p_start && p_end <= raw.len else { return 0, false; }
        let payload = raw[p_start..p_end];
        if fh.frame_type == rfc::H3_FRAME_HEADERS {
            var pseudo = http3::PseudoHeaders { .. };
            var hmap = http::HeaderMap { .. };
            let qerr = http3::decode_qpack_to_map(qtable, payload, pseudo, hmap, 16384);
            guard qerr == http3::QpackError.None else { return 0, false; }
            status = pseudo.status;
        } else if fh.frame_type == rfc::H3_FRAME_DATA {
            guard out_body.try_append(payload) else { return 0, false; }
        }
        off = p_end;
    }
    return status, status > 0;
}

fn send_h3_request_and_wait(
    c:         ProbeClient&,
    method:    const u8[:],
    path:      const u8[:],
    req_body:  const u8[:],
    extra_raw: const u8[:],
    out_body:  u8[..65536]&,
) -> i32, bool {
    let sid, ok_s = quic::quic_endpoint_open_bidi_stream(c.ep, c.conn_id);
    guard ok_s else { return 0, false; }
    c.rx_stream_id = sid;
    c.rx_buf.clear();
    c.rx_fin = false;

    var wire: u8[..1024] = [];
    guard encode_h3_request_headers(method, path, "localhost", wire) else { return 0, false; }
    if req_body.len > 0 {
        guard http3::encode_data_frame(wire, req_body) else { return 0, false; }
    }
    if extra_raw.len > 0 {
        guard wire.try_append(extra_raw) else { return 0, false; }
    }
    let _, ok_w = quic::quic_endpoint_stream_write(c.ep, c.conn_id, sid, wire[..], true);
    guard ok_w else { return 0, false; }

    let dl = goose_core::add_sat_u64(core::as_nanos(core::monotonic_now()), PROBE_TIMEOUT_NS);
    while core::as_nanos(core::monotonic_now()) < dl {
        let now_ns = core::as_nanos(core::monotonic_now());
        let got = step_probe_io(c, now_ns);
        if c.rx_fin {
            return decode_h3_response_frames(c.rx_buf[..], out_body);
        }
        if c.closed { return 0, false; }
        if !got { core::sleep(core::Duration { nanos: PROBE_SLEEP_NS }); }
    }
    return 0, false;
}

fn emit_probe(name: const u8[:], ok: bool, detail: const u8[:]) {
    print("PROBE\t", name, "\t", if ok { "PASS" } else { "FAIL" }, "\t", detail, "\n");
}

fn emit_err_probe(name: const u8[:], expected: u64, got: u64, saw_close: bool) {
    let ok = saw_close && got == expected;
    var det: u8[..64] = [];
    if saw_close {
        let _ = det.try_append("-> err=0x");
        goose_core::format_u64_hex_fixed(got, 4, det, false);
    } else {
        let _ = det.try_append("-> no CONNECTION_CLOSE");
    }
    emit_probe(name, ok, det[..]);
}

fn probe_ctrl_error(
    host:     const u8[:],
    port:     u16,
    name:     const u8[:],
    payload:  const u8[:],
    expected: u64,
) {
    var c = ProbeClient { .. };
    defer close_probe_client(c);
    guard dial_h3_probe(host, port, rfc::QUIC_VERSION_1, c) else {
        emit_probe(name, false, "-> handshake failed");
        return;
    }
    guard open_client_ctrl_stream(c, payload) else {
        emit_probe(name, false, "-> ctrl write failed");
        return;
    }
    let err, closed = wait_for_close_error(c, 2500000000);
    emit_err_probe(name, expected, err, closed);
}

fn probe_req_stream_error(
    host:     const u8[:],
    port:     u16,
    name:     const u8[:],
    raw_req:  const u8[:],
    expected: u64,
) {
    var c = ProbeClient { .. };
    defer close_probe_client(c);
    guard dial_h3_probe(host, port, rfc::QUIC_VERSION_1, c) else {
        emit_probe(name, false, "-> handshake failed");
        return;
    }
    let _ = open_client_ctrl_stream(c, "\x04\x00");
    let sid, ok_s = quic::quic_endpoint_open_bidi_stream(c.ep, c.conn_id);
    guard ok_s else {
        emit_probe(name, false, "-> open bidi failed");
        return;
    }
    let _, ok_w = quic::quic_endpoint_stream_write(c.ep, c.conn_id, sid, raw_req, true);
    guard ok_w else {
        emit_probe(name, false, "-> bidi write failed");
        return;
    }
    let err, closed = wait_for_close_error(c, 2500000000);
    emit_err_probe(name, expected, err, closed);
}

fn probe_handshake_and_grease(host: const u8[:], port: u16) {
    var c1 = ProbeClient { .. };
    defer close_probe_client(c1);
    let ok_v1 = dial_h3_probe(host, port, rfc::QUIC_VERSION_1, c1)
        && wait_for_srv_ctrl_settings(c1, 2000000000);
    var c2 = ProbeClient { .. };
    defer close_probe_client(c2);
    let ok_v2 = dial_h3_probe(host, port, rfc::QUIC_VERSION_2, c2)
        && wait_for_srv_ctrl_settings(c2, 2000000000);
    emit_probe(
        "valid_initial_1200b_control_and_grease",
        ok_v1 && ok_v2,
        if ok_v1 && ok_v2 {
            "-> QUIC v1+v2 encrypted HS + Server Control SETTINGS"
        } else {
            "-> encrypted v1/v2 HS or SETTINGS failed"
        },
    );
}

fn probe_grease_and_resilience(host: const u8[:], port: u16) {
    var c_gr = ProbeClient { .. };
    defer close_probe_client(c_gr);
    var body: u8[..65536] = [];
    var ok_gr = false;
    if dial_h3_probe(host, port, rfc::QUIC_VERSION_1, c_gr) {
        let _ = open_client_ctrl_stream(c_gr, "\x04\x00");
        let st, ok_r = send_h3_request_and_wait(
            c_gr, "GET", "/", "", "\x21\x02\xaa\xbb\x40\x40\x00", body,
        );
        ok_gr = ok_r && st == 200 && body[..] == "Hello from goose-wing HTTP/3!";
    }
    emit_probe("unknown_grease_frames_tolerated", ok_gr, "-> encrypted HTTP/3 200 OK");

    var c_set = ProbeClient { .. };
    defer close_probe_client(c_set);
    var ok_set = false;
    var dup_err: u64 = 0;
    var dup_closed = false;
    if dial_h3_probe(host, port, rfc::QUIC_VERSION_1, c_set) &&
        open_client_ctrl_stream(c_set, "\x04\x02\x21\x05") {
        let st, ok_r = send_h3_request_and_wait(c_set, "GET", "/", "", "", body);
        ok_set = ok_r && st == 200 && body[..] == "Hello from goose-wing HTTP/3!";
        let _, ok_w = quic::quic_endpoint_stream_write(
            c_set.ep, c_set.conn_id, c_set.ctrl_stream_id, "\x04\x00", false,
        );
        if ok_w {
            dup_err, dup_closed = wait_for_close_error(c_set, 2500000000);
        }
    }
    emit_probe("valid_settings_with_grease_id_0x21", ok_set, "-> accepted + GET / 200 OK");
    emit_err_probe("duplicate_settings_frame_on_control", rfc::H3_ERR_FRAME_UNEXPECTED, dup_err, dup_closed);
}

fn run_h3spec_encrypted_suite(host: const u8[:], port: u16) -> i32 {
    probe_handshake_and_grease(host, port);

    probe_ctrl_error(
        host, port, "forbidden_h2_settings_enable_push_0x02", "\x04\x02\x02\x01",
        rfc::H3_ERR_SETTINGS_ERROR,
    );
    probe_ctrl_error(
        host, port, "forbidden_h2_settings_max_frame_size_0x05", "\x04\x02\x05\x01",
        rfc::H3_ERR_SETTINGS_ERROR,
    );
    probe_ctrl_error(
        host, port, "duplicate_settings_identifier", "\x04\x04\x06\x10\x06\x20",
        rfc::H3_ERR_SETTINGS_ERROR,
    );
    probe_ctrl_error(
        host, port, "truncated_settings_payload", "\x04\x01\x06",
        rfc::H3_ERR_FRAME_ERROR,
    );
    probe_req_stream_error(
        host, port, "data_before_headers_request_stream", "\x00\x05early",
        rfc::H3_ERR_FRAME_UNEXPECTED,
    );

    probe_grease_and_resilience(host, port);

    probe_ctrl_error(
        host, port, "forbidden_h2_settings_max_concurrent_streams_0x03", "\x04\x02\x03\x01",
        rfc::H3_ERR_SETTINGS_ERROR,
    );
    probe_ctrl_error(
        host, port, "forbidden_h2_settings_initial_window_size_0x04", "\x04\x02\x04\x01",
        rfc::H3_ERR_SETTINGS_ERROR,
    );
    probe_ctrl_error(
        host, port, "duplicate_settings_qpack_blocked_0x07", "\x04\x04\x07\x01\x07\x02",
        rfc::H3_ERR_SETTINGS_ERROR,
    );
    probe_ctrl_error(
        host, port, "truncated_settings_varint_value", "\x04\x02\x06\x40",
        rfc::H3_ERR_FRAME_ERROR,
    );

    var req_with_set: u8[..1024] = [];
    let _ = encode_h3_request_headers("GET", "/", "localhost", req_with_set);
    let _ = req_with_set.try_append("\x04\x00");
    probe_req_stream_error(
        host, port, "forbidden_settings_on_request_stream", req_with_set[..],
        rfc::H3_ERR_FRAME_UNEXPECTED,
    );

    var req_with_goaway: u8[..1024] = [];
    let _ = encode_h3_request_headers("GET", "/", "localhost", req_with_goaway);
    let _ = req_with_goaway.try_append("\x07\x01\x00");
    probe_req_stream_error(
        host, port, "forbidden_goaway_on_request_stream", req_with_goaway[..],
        rfc::H3_ERR_FRAME_UNEXPECTED,
    );
    return 0;
}

fn run_single_get(host: const u8[:], port: u16, path: const u8[:], version: u32) -> i32 {
    var c = ProbeClient { .. };
    defer close_probe_client(c);
    guard dial_h3_probe(host, port, version, c) else {
        print("GET_FAIL\thandshake_failed\n");
        return 1;
    }
    let _ = open_client_ctrl_stream(c, "\x04\x00");
    var body: u8[..65536] = [];
    let st, ok = send_h3_request_and_wait(c, "GET", path, "", "", body);
    guard ok else {
        print("GET_FAIL\trequest_failed\n");
        return 1;
    }
    print("GET_OK\t", st, "\t", body[..], "\n");
    return 0;
}

fn run_client_suite(host: const u8[:], port: u16) -> i32 {
    var c = ProbeClient { .. };
    defer close_probe_client(c);
    guard dial_h3_probe(host, port, rfc::QUIC_VERSION_1, c) else {
        print("H3_NATIVE_GET_ROOT: FAIL\n");
        print("H3_NATIVE_GET_QUERY: FAIL\n");
        print("H3_NATIVE_POST_DATA: FAIL\n");
        return 1;
    }
    let _ = open_client_ctrl_stream(c, "\x04\x04\x01\x00\x07\x00");
    var body: u8[..65536] = [];

    let st1, ok1 = send_h3_request_and_wait(c, "GET", "/", "", "", body);
    let p1 = ok1 && st1 == 200 && body[..] == "Hello from goose-wing HTTP/3!";
    print(if p1 { "H3_NATIVE_GET_ROOT: PASS\n" } else { "H3_NATIVE_GET_ROOT: FAIL\n" });

    let st2, ok2 = send_h3_request_and_wait(c, "GET", "/api/info?client=goose-wing&v=3", "", "", body);
    let p2 = ok2 && st2 == 200 && body[..] == "{\"protocol\":\"h3\",\"engine\":\"goose-wing\"}";
    print(if p2 { "H3_NATIVE_GET_QUERY: PASS\n" } else { "H3_NATIVE_GET_QUERY: FAIL\n" });

    let st3, ok3 = send_h3_request_and_wait(c, "POST", "/echo", "NativeH3PostBody_2026", "", body);
    let p3 = ok3 && st3 == 200 && body[..] == "H3_POST_ACK";
    print(if p3 { "H3_NATIVE_POST_DATA: PASS\n" } else { "H3_NATIVE_POST_DATA: FAIL\n" });

    return if p1 && p2 && p3 { 0 } else { 1 };
}

fn run_concurrent_two_gets(host: const u8[:], port: u16) -> i32 {
    var c = ProbeClient { .. };
    defer close_probe_client(c);
    guard dial_h3_probe(host, port, rfc::QUIC_VERSION_1, c) else {
        print("MULTI_FAIL\thandshake_failed\n");
        return 1;
    }
    let _ = open_client_ctrl_stream(c, "\x04\x04\x01\x00\x07\x00");
    let s1, ok1 = quic::quic_endpoint_open_bidi_stream(c.ep, c.conn_id);
    let s2, ok2 = quic::quic_endpoint_open_bidi_stream(c.ep, c.conn_id);
    guard ok1 && ok2 else {
        print("MULTI_FAIL\topen_streams_failed\n");
        return 1;
    }
    c.rx_stream_id = s1;
    c.rx_stream2_id = s2;
    var w1: u8[..1024] = [];
    var w2: u8[..1024] = [];
    let _ = encode_h3_request_headers("GET", "/", "localhost", w1);
    let _ = encode_h3_request_headers("GET", "/api/info", "localhost", w2);
    let _, _ = quic::quic_endpoint_stream_write(c.ep, c.conn_id, s1, w1[..], true);
    let _, _ = quic::quic_endpoint_stream_write(c.ep, c.conn_id, s2, w2[..], true);

    let dl = goose_core::add_sat_u64(core::as_nanos(core::monotonic_now()), PROBE_TIMEOUT_NS);
    while core::as_nanos(core::monotonic_now()) < dl {
        let now_ns = core::as_nanos(core::monotonic_now());
        let got = step_probe_io(c, now_ns);
        if c.rx_fin && c.rx_fin2 {
            var b1: u8[..65536] = [];
            var b2: u8[..65536] = [];
            let st1, d1 = decode_h3_response_frames(c.rx_buf[..], b1);
            let st2, d2 = decode_h3_response_frames(c.rx_buf2[..], b2);
            if d1 && d2 && st1 == 200 && st2 == 200 {
                print("MULTI_OK\t", b1[..], "\t", b2[..], "\n");
                return 0;
            }
            print("MULTI_FAIL\tdecode_failed\n");
            return 1;
        }
        if c.closed { break; }
        if !got { core::sleep(core::Duration { nanos: PROBE_SLEEP_NS }); }
    }
    print("MULTI_FAIL\ttimeout\n");
    return 1;
}

fn main() {
    let a = args();
    guard a.len >= 4 else {
        print("USAGE: udp_probe <h3spec|get|suite|multi-get> <host> <port> [path] [v2]\n");
        exit(2);
    }
    let mode = a[1];
    let host = a[2];
    let port_u, ok_p = a[3].parse_u64_dec();
    guard ok_p && port_u > 0 && port_u <= 65535 else {
        print("ERR: invalid port\n");
        exit(2);
    }
    let port = port_u as u16;
    if mode == "h3spec" {
        exit(run_h3spec_encrypted_suite(host, port));
    }
    if mode == "suite" {
        exit(run_client_suite(host, port));
    }
    if mode == "multi-get" {
        exit(run_concurrent_two_gets(host, port));
    }
    if mode == "get" {
        let path = if a.len >= 5 { a[4] } else { "/" };
        let ver = if a.len >= 6 && a[5] == "v2" { rfc::QUIC_VERSION_2 } else { rfc::QUIC_VERSION_1 };
        exit(run_single_get(host, port, path, ver));
    }
    print("ERR: unknown mode\n");
    exit(2);
}

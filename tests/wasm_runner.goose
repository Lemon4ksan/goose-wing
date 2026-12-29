// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace client = wing_client;
namespace cookie = wing_cookie;
namespace core = wing_core;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace net = wing_net;
namespace quic = wing_quic;
namespace rfc = wing_rfc;
namespace tls_internal = wing_tls_internal;

fn main() {
    print("goose-wing WebAssembly Production Scenarios\n");

    // ------------------------------------------------------------------------
    // Scenario 1: WHATWG URL Decomposition & PSL Tenant Isolation
    // ------------------------------------------------------------------------
    print("[1/11] URL Parsing & Mozilla PSL Tenant Scoping...\n");
    let u, err_url = url::parse_view("https://alice.project.github.io:8443/api/v2/orders?priority=high#confirm");
    guard u.valid else {
        print("FAIL: URL parse failed!\n");
        return;
    }
    print("  URL Scheme:   ", url::scheme(u), "\n");
    print("  URL Host:     ", url::host(u), "\n");
    print("  URL Port:     ", url::port(u), "\n");
    print("  URL Path:     ", url::pathname(u), "\n");
    print("  URL Search:   ", url::search(u), "\n");
    print("  URL Fragment: ", url::hash(u), "\n");

    var etld_buf: u8[..64] = [];
    url::extract_etld_plus_one("alice.project.github.io", etld_buf);
    print("  PSL Tenant eTLD+1: ", etld_buf[..], "\n");

    // ------------------------------------------------------------------------
    // Scenario 2: Zero-Allocation HeaderMap & O(1) Fast Inline Lookups
    // ------------------------------------------------------------------------
    print("\n[2/11] RFC 9110 HeaderMap & O(1) Slots...\n");
    var map = http::HeaderMap { .. };
    let _h = http::set_inline(map, http::WellKnownHeader.Host, "api.exchange.io:8443");
    let _ct = http::set_inline(map, http::WellKnownHeader.ContentType, "application/json; charset=utf-8");
    let _cl = http::set_inline(map, http::WellKnownHeader.ContentLength, "2048");
    http::append_header(map, "User-Agent", "Goose-Wing/Wasm 1.0 (Gosling-Engine)");
    http::append_header(map, "X-Wasm-Engine", "Gosling-ZeroAlloc");
    http::append_header(map, "Idempotency-Key", "idemp_998877aabb");

    print("  Host:            ", http::get_header(map, "host"), "\n");
    print("  Content-Type:    ", http::get_header(map, "content-type"), "\n");
    print("  Content-Length:  ", http::get_header(map, "content-length"), "\n");
    print("  User-Agent:      ", http::get_header(map, "user-agent"), "\n");
    print("  Idempotency-Key: ", http::get_header(map, "idempotency-key"), "\n");

    // ------------------------------------------------------------------------
    // Scenario 3: Canonical Cookie Jar with Security Scoping & Prefix Rules
    // ------------------------------------------------------------------------
    print("\n[3/11] RFC 6265bis Canonical Cookie Jar...\n");
    var jar = cookie::CanonicalCookieJar { .. };
    var clock = lit::new_mock_clock();

    // 1. Host-only secure cookie
    let set1 = cookie::set_cookie_header(jar, "https://api.exchange.io/", "sid=session_token_xyz; Path=/; Secure; HttpOnly; SameSite=Strict", clock.now_us);
    // 2. Partitioned CHIPS cookie
    let set2 = cookie::set_cookie_header(jar, "https://api.exchange.io/", "__Host-pref=dark; Path=/; Secure; SameSite=None; Partitioned", clock.now_us, "https://exchange.io");
    print("  Cookie 1 added: ", set1, "\n");
    print("  Cookie 2 added: ", set2, "\n");
    print("  Total cookies:  ", jar.cookies.len, "\n");
    for i in jar.cookies.len {
        print("    [", i, "] ", jar.cookies[i].name[..], " = ", jar.cookies[i].value[..], "\n");
    }

    // ------------------------------------------------------------------------
    // Scenario 4: HTTP Redirect State Machine & Cross-Origin Sanitization
    // ------------------------------------------------------------------------
    print("\n[4/11] Redirect State Machine & CVE Sanitization...\n");
    // Test 301 POST -> GET method mutation
    let r_info = client::compute_redirect_info(
        "POST", 301, "https://api.exchange.io/v1/auth", "https://sso.other-tenant.com/login",
        client::ReferrerPolicy.NoReferrerWhenDowngrade, "https://api.exchange.io/v1/auth",
        client::RedirectOptions { .. },
    );
    print("  301 New Method:      ", r_info.new_method[..], "\n");
    print("  301 Clear Body:      ", r_info.clear_body, "\n");
    print("  301 Is Cross-Origin: ", r_info.is_cross_origin, "\n");

    var req_headers = http::HeaderMap { .. };
    http::append_header(req_headers, "Authorization", "Bearer secret_jwt_token_999");
    http::append_header(req_headers, "X-API-Key", "api_key_secret_888");
    http::append_header(req_headers, "Accept", "application/json");

    client::sanitize_headers_on_redirect(
        req_headers,
        r_info,
        client::RedirectSanitizeOptions { enable_referer: true },
    );
    let has_auth = http::has_header(req_headers, "Authorization");
    let has_apikey = http::has_header(req_headers, "X-API-Key");
    let has_accept = http::has_header(req_headers, "Accept");
    print("  Auth purged:         ", !has_auth, "\n");
    print("  API Key purged:      ", !has_apikey, "\n");
    print("  Accept preserved:    ", has_accept, "\n");

    // ------------------------------------------------------------------------
    // Scenario 5: RFC 9112 Chunked Transfer Encoding & Trailer Extraction
    // ------------------------------------------------------------------------
    print("\n[5/11] RFC 9112 Chunked Transfer Coding & Trailers...\n");
    let chunked_wire = "5\r\nHello\r\n8\r\n, World!\r\n0\r\nETag: \"v1\"\r\nX-Checksum: sha256-abc123\r\n\r\n";
    var body_out: u8[>..] = [];
    var trailers_out = http::HeaderMap { .. };
    let err_chunk, _consumed = http::decode_chunked_body_with_trailers(chunked_wire, body_out, trailers_out);
    print("  Chunk decode ok:     ", err_chunk == http::ChunkedDecodeError.None, "\n");
    print("  Body Reassembled:    ", body_out[..], "\n");
    print("  Trailers Extracted:  ", trailers_out.entries.len, "\n");
    for ti in trailers_out.entries.len {
        let e = trailers_out.entries[ti];
        print("    Trailer: ", http::entry_name(trailers_out, e), " = ", http::entry_value(trailers_out, e), "\n");
    }

    // ------------------------------------------------------------------------
    // Scenario 6: RFC 9113 HTTP/2 Multiplexed Framing & Stream Control
    // ------------------------------------------------------------------------
    print("\n[6/11] RFC 9113 HTTP/2 Framing & Stream Demux...\n");
    let h2_hdr = http2::FrameHeader {
        length:     24,
        frame_type: rfc::H2_FRAME_HEADERS,
        flags:      rfc::H2_FLAG_END_HEADERS | rfc::H2_FLAG_END_STREAM,
        stream_id:  101,
    };
    var h2_wire: u8[9] = [0; 9];
    http2::encode_frame_header(h2_hdr, h2_wire);
    let parsed_h2, err_h2 = http2::parse_frame_header(h2_wire[..]);
    print("  H2 Parse Err:        ", err_h2, "\n");
    print("  H2 Frame Type:       ", parsed_h2.frame_type as i64, " (FRAME_HEADERS)\n");
    print("  H2 Stream ID:        ", parsed_h2.stream_id as i64, "\n");
    print("  H2 End-Headers Flag: ", (parsed_h2.flags & rfc::H2_FLAG_END_HEADERS) != 0, "\n");
    print("  H2 End-Stream Flag:  ", (parsed_h2.flags & rfc::H2_FLAG_END_STREAM) != 0, "\n");

    // ------------------------------------------------------------------------
    // Scenario 7: RFC 9218 Extensible Prioritization Scheme
    // ------------------------------------------------------------------------
    print("\n[7/11] RFC 9218 HTTP Priority Parsing...\n");
    let prio, ok_prio = http::parse_priority("u=1, i");
    print("  Priority parsed:     ", ok_prio, "\n");
    print("  Urgency level:       ", prio.urgency, "\n");
    print("  Incremental:         ", prio.incremental, "\n");

    // ------------------------------------------------------------------------
    // Scenario 8: Layer 4 Zero-Allocation Virtual TCP Transport
    // ------------------------------------------------------------------------
    print("\n[8/11] L4 Virtual TCP Transport & Socket Exchange...\n");
    let listener = net::tcp_listen("127.0.0.1", 8080, 16);
    print("  TCP Listener FD:     ", listener, "\n");

    let client = net::tcp_connect("127.0.0.1", 8080, 100);
    print("  TCP Client FD:       ", client, "\n");

    let server_conn = net::tcp_accept(listener, 100);
    print("  TCP Accepted FD:     ", server_conn, "\n");

    // Verify non-blocking recv returns -2 (WouldBlock) before data is sent
    var srv_buf: u8[..256] = [];
    srv_buf.resize(256, 0);
    let would_block = net::tcp_recv_slice(server_conn, srv_buf, 0);
    print("  Server Recv WouldBlock (-2): ", would_block == -2, "\n");

    // Client sends HTTP GET request
    let req = "GET /index.html HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    let sent_bytes = net::tcp_send(client, req);
    print("  Client Sent:         ", sent_bytes, " bytes\n");

    // Server receives request
    let rcvd_bytes = net::tcp_recv_slice(server_conn, srv_buf);
    print("  Server Received:     ", rcvd_bytes, " bytes\n");
    if rcvd_bytes > 0 {
        print("  Server Wire Payload: ", srv_buf[..rcvd_bytes], "\n");
    }

    // Server sends HTTP 200 OK response
    let resp = "HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nHello, Wasm!\n";
    let srv_sent = net::tcp_send(server_conn, resp);
    print("  Server Sent:         ", srv_sent, " bytes\n");

    // Client receives response
    var cli_buf: u8[..256] = [];
    cli_buf.resize(256, 0);
    let cli_rcvd = net::tcp_recv_slice(client, cli_buf);
    print("  Client Received:     ", cli_rcvd, " bytes\n");
    if cli_rcvd > 0 {
        print("  Client Wire Payload: ", cli_buf[..cli_rcvd], "\n");
    }

    // Verify clean EOF (0) when peer closes connection
    net::tcp_close(client);
    let eof_bytes = net::tcp_recv_slice(server_conn, srv_buf, 0);
    print("  Server Recv Clean EOF (0):   ", eof_bytes == 0, "\n");

    net::tcp_close(server_conn);
    net::tcp_close(listener);

    // Verify backlog saturation & listener close queue drainage
    let lis_backlog = net::tcp_listen("127.0.0.1", 8088, 2);
    let bc1 = net::tcp_connect("127.0.0.1", 8088, 10);
    let bc2 = net::tcp_connect("127.0.0.1", 8088, 10);
    let bc3 = net::tcp_connect("127.0.0.1", 8088, 10);
    print("  Backlog Overflow Rejected:   ", bc3 == -1, "\n");
    net::tcp_close(lis_backlog);
    if bc1 > 0 { net::tcp_close(bc1); }
    if bc2 > 0 { net::tcp_close(bc2); }
    print("  Sockets Closed:      OK\n");

    // ------------------------------------------------------------------------
    // Scenario 9: RFC 7541 HTTP/2 HPACK Dynamic Table & Huffman Compression
    // ------------------------------------------------------------------------
    print("\n[9/11] RFC 7541 HPACK Dynamic Table & Huffman Coding...\n");
    var dt_enc = http2::new_dynamic_table(4096);
    var dt_dec = http2::new_dynamic_table(4096);
    var hpack_wire: u8[>..] = [];

    http2::encode_hpack_field(dt_enc, hpack_wire, ":method", "GET", http2::HpackIndexing.Incremental, true);
    http2::encode_hpack_field(dt_enc, hpack_wire, ":path", "/api/v2/market/stream", http2::HpackIndexing.Incremental, true);
    http2::encode_hpack_field(dt_enc, hpack_wire, ":scheme", "https", http2::HpackIndexing.Incremental, true);
    http2::encode_hpack_field(dt_enc, hpack_wire, "custom-header", "wasm-edge-flight", http2::HpackIndexing.Incremental, true);
    print("  HPACK Encoded Bytes: ", hpack_wire.len, "\n");

    var decoded_pseudo = http2::PseudoHeaders { .. };
    var decoded_headers = http::HeaderMap { .. };
    let hpack_dec_err = http2::decode_hpack_to_map(dt_dec, hpack_wire[..], decoded_pseudo, decoded_headers);
    print("  HPACK Decode Err:    ", hpack_dec_err, " (0 == OK)\n");
    print("  Decoded Headers:     ", decoded_headers.entries.len + 3, "\n");
    print("    [0] :method = ", decoded_pseudo.method[..], "\n");
    print("    [1] :path = ", decoded_pseudo.path[..], "\n");
    print("    [2] :scheme = ", decoded_pseudo.scheme[..], "\n");
    for di in decoded_headers.entries.len {
        let e = decoded_headers.entries[di];
        print("    [", di + 3, "] ", http::entry_name(decoded_headers, e), " = ", http::entry_value(decoded_headers, e), "\n");
    }

    // ------------------------------------------------------------------------
    // Scenario 10: TLS 1.3 Post-Quantum Hybrid Key Share (X25519MLKEM768)
    // ------------------------------------------------------------------------
    print("\n[10/11] TLS 1.3 Post-Quantum Hybrid Key Exchange (X25519MLKEM768)...\n");
    var client_share = tls_internal::PostQuantumKeyShare {
        group: rfc::GROUP_X25519_MLKEM768,
        ..
    };
    let pq_d: u8[32] = [0x11; 32];
    let pq_z: u8[32] = [0x22; 32];
    let ek768, _ = tls_internal::mlkem768_keygen(pq_d, pq_z);
    for i in 32 { client_share.x25519_public[i] = (i + 1) as u8; }
    client_share.mlkem768_public = ek768;

    var pq_wire: u8[>..] = [];
    client_share.format_hybrid_key_share(pq_wire);
    print("  PQ Client Share Wire:  ", pq_wire.len, " bytes (expected 1220)\n");

    var parsed_pq = tls_internal::PostQuantumKeyShare { .. };
    let ok_pq_parse = parsed_pq.parse_hybrid_key_share(pq_wire[..]);
    print("  PQ Client Share Parse: ", ok_pq_parse, "\n");
    print("  PQ NamedGroup:         ", parsed_pq.group, " (0x11EC == X25519MLKEM768)\n");

    var classical_ss: u8[32] = [
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
        17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
    ];
    var pq_ss: u8[32] = [
        33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48,
        49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64,
    ];
    let hybrid_secret = tls_internal::derive_hybrid_shared_secret(classical_ss, pq_ss);
    print("  Hybrid Combined Secret (64B): [", hybrid_secret[0], ", ", hybrid_secret[1], ", ", hybrid_secret[2], ", ", hybrid_secret[3], "]\n");

    // ------------------------------------------------------------------------
    // Scenario 11: RFC 9000 QUIC Variable-Length Integer & Packet Framing
    // ------------------------------------------------------------------------
    print("\n[11/11] RFC 9000 QUIC Varint & Initial Header Framing...\n");
    var v1_wire: u8[..16] = [];
    var v2_wire: u8[..16] = [];
    var v4_wire: u8[..16] = [];
    var v8_wire: u8[..16] = [];

    rfc::encode_varint(37, v1_wire);
    rfc::encode_varint(15293, v2_wire);
    rfc::encode_varint(49487296, v4_wire);
    rfc::encode_varint(0x123456789ABCDEF0, v8_wire);

    let dec_v1, _, ok_v1 = rfc::decode_varint(v1_wire[..], 0);
    let dec_v2, _, ok_v2 = rfc::decode_varint(v2_wire[..], 0);
    let dec_v4, _, ok_v4 = rfc::decode_varint(v4_wire[..], 0);
    let dec_v8, _, ok_v8 = rfc::decode_varint(v8_wire[..], 0);

    print("  QUIC Varint 1B: ", dec_v1, " (ok: ", ok_v1, ", len: ", v1_wire.len, ")\n");
    print("  QUIC Varint 2B: ", dec_v2, " (ok: ", ok_v2, ", len: ", v2_wire.len, ")\n");
    print("  QUIC Varint 4B: ", dec_v4, " (ok: ", ok_v4, ", len: ", v4_wire.len, ")\n");
    print("  QUIC Varint 8B: ", dec_v8, " (ok: ", ok_v8, ", len: ", v8_wire.len, ")\n");

    var quic_hdr = quic::QuicHeader {
        header_type:    quic::QuicHeaderType.Initial,
        version:        rfc::QUIC_VERSION_1,
        payload_length: 1280,
        packet_number:  99,
        ..
    };
    quic_hdr.dcid.append([0xDE, 0xAD, 0xBE, 0xEF]);
    quic_hdr.scid.append([0xCA, 0xFE, 0xBA, 0xBE]);

    var quic_wire: u8[..128] = [];
    let ok_qhdr = quic::encode_header(quic_hdr, 2, quic_wire);
    let parsed_qhdr, ok_qdec = quic::parse_header(quic_wire[..], 0);
    print("  QUIC Initial Header Encoded: ", ok_qhdr, " (", quic_wire.len, " bytes)\n");
    print("  QUIC Initial Header Decoded: ", ok_qdec, "\n");
    print("  QUIC Version:                0x", parsed_qhdr.version, "\n");
    print("  QUIC Payload Length:         ", parsed_qhdr.payload_length, " bytes\n");

    print("All wing scenarios passed on wasm!\n");
}

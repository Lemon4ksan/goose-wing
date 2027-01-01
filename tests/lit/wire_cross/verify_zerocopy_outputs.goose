// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Zero-copy slice-output and binary-address API variants for DNS, HTTP/2, HTTP/3, and QUIC.
// RUN: goose %s | %FileCheck %s

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace core = wing_core;
namespace dns = wing_dns;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace http3 = wing_http3;
namespace quic = wing_quic;
namespace rfc = wing_rfc;
namespace tls = wing_tls;

fn test_dns_slice_outputs() {
    var grow: u8[..512] = [];
    assert(dns::build_query("example.com", rfc::DNS_QTYPE_A, 0x1234, grow));
    var raw: u8[256] = [0; 256];
    let n, ok = dns::build_query_into("example.com", rfc::DNS_QTYPE_A, 0x1234, raw[..]);
    assert(ok && n == grow.len && raw[..n] == grow[..]);
    let nf, okf = dns::build_query_into("example.com", rfc::DNS_QTYPE_A, 0x1234, raw[..4]);
    assert(!okf && nf == 0);

    let opt = dns::Edns0Options { .. };
    var grow_edns: u8[..512] = [];
    assert(dns::build_query_edns("example.com", rfc::DNS_QTYPE_A, 0x1234, opt, grow_edns));
    var raw_edns: u8[256] = [0; 256];
    let ne, oke = dns::build_query_edns_into("example.com", rfc::DNS_QTYPE_A, 0x1234, opt, raw_edns[..]);
    assert(oke && ne == grow_edns.len && raw_edns[..ne] == grow_edns[..]);
    let nef, okef = dns::build_query_edns_into(
        "example.com", rfc::DNS_QTYPE_A, 0x1234, opt, raw_edns[..4],
    );
    assert(!okef && nef == 0);
}

fn test_http3_slice_outputs() {
    var hdr_grow: u8[..16] = [];
    assert(http3::encode_frame_header(hdr_grow, rfc::H3_FRAME_DATA, 42));
    var hdr_raw: u8[16] = [0; 16];
    let hn = http3::encode_frame_header_into(hdr_raw[..], rfc::H3_FRAME_DATA, 42);
    assert(hn == hdr_grow.len && hdr_raw[..hn] == hdr_grow[..]);

    var dh_raw: u8[16] = [0; 16];
    let dhn, ok_dh = http3::h3_edge_encode_data_frame_header(42, dh_raw[..]);
    assert(ok_dh && dhn == hn && dh_raw[..dhn] == hdr_raw[..hn]);
    let dhnf, ok_dhf = http3::h3_edge_encode_data_frame_header(42, dh_raw[..1]);
    assert(!ok_dhf && dhnf == 0);

    var data_grow: u8[..64] = [];
    assert(http3::encode_data_frame(data_grow, "hello"));
    var data_raw: u8[64] = [0; 64];
    let dn = http3::encode_data_frame_into(data_raw[..], "hello");
    assert(dn == data_grow.len && data_raw[..dn] == data_grow[..]);

    var out_data: u8[64] = [0; 64];
    let fdn = http3::h3_edge_encode_data_frame_into("hello", out_data[..]);
    assert(fdn == data_grow.len && out_data[..fdn] == data_grow[..]);

    var sess = http3::h3_edge_open();
    defer http3::h3_edge_close(sess);
    var hdrs = http::HeaderMap { .. };
    assert(http::append_header(hdrs, "x-test", "1"));
    var resp_grow: u8[>..] = [];
    assert(http3::h3_edge_encode_response_headers(sess, 200, hdrs, resp_grow));
    var resp_raw: u8[256] = [0; 256];
    let rn = http3::h3_edge_encode_response_headers_into(sess, 200, hdrs, resp_raw[..]);
    assert(rn == resp_grow.len && resp_raw[..rn] == resp_grow[..]);

    var resp_grow_sid: u8[>..] = [];
    assert(http3::h3_edge_encode_response_headers(sess, 200, hdrs, resp_grow_sid, 4));
    var resp_raw_sid: u8[256] = [0; 256];
    let rsn = http3::h3_edge_encode_response_headers_into(sess, 200, hdrs, resp_raw_sid[..], 4);
    assert(rsn == resp_grow_sid.len && resp_raw_sid[..rsn] == resp_grow_sid[..]);

    var arena = http::OverflowArena { .. };
    var spill_grow: u8[>..] = [];
    assert(http3::h3_edge_encode_response_headers_spill(sess, 200, hdrs, arena, spill_grow));
    var spill_raw: u8[512] = [0; 512];
    let spn = http3::h3_edge_encode_response_headers_spill_into(sess, 200, hdrs, arena, spill_raw[..]);
    assert(spn == spill_grow.len && spill_raw[..spn] == spill_grow[..]);

    var spill_grow_sid: u8[>..] = [];
    assert(http3::h3_edge_encode_response_headers_spill(sess, 200, hdrs, arena, spill_grow_sid, 4));
    var spill_raw_sid: u8[512] = [0; 512];
    let spsn = http3::h3_edge_encode_response_headers_spill_into(sess, 200, hdrs, arena, spill_raw_sid[..], 4);
    assert(spsn == spill_grow_sid.len && spill_raw_sid[..spsn] == spill_grow_sid[..]);

    var ctrl_grow: u8[>..] = [];
    var qenc_grow: u8[>..] = [];
    var qdec_grow: u8[>..] = [];
    assert(http3::h3_edge_encode_uni_preambles(sess, ctrl_grow, qenc_grow, qdec_grow));
    var ctrl_raw: u8[256] = [0; 256];
    var qenc_raw: u8[16]  = [0; 16];
    var qdec_raw: u8[16]  = [0; 16];
    let cl, el, dl, ok_p = http3::h3_edge_encode_uni_preambles_into(
        sess, ctrl_raw[..], qenc_raw[..], qdec_raw[..],
    );
    assert(ok_p && cl == ctrl_grow.len && el == qenc_grow.len && dl == qdec_grow.len);
    assert(ctrl_raw[..cl] == ctrl_grow[..] && qenc_raw[..el] == qenc_grow[..] &&
        qdec_raw[..dl] == qdec_grow[..]);

    var qd_out: u8[16] = [0; 16];
    assert(http3::h3_edge_drain_qpack_decoder_into(sess, qd_out[..]) == 0);
}

fn test_http2_data_header_and_iov() {
    let expected_hdr = http2::FrameHeader {
        length:     5,
        frame_type: rfc::H2_FRAME_DATA,
        flags:      rfc::H2_FLAG_END_STREAM,
        stream_id:  1,
    };
    var hdr_grow: u8[9] = [0; 9];
    http2::encode_frame_header(expected_hdr, hdr_grow);
    var hdr_raw: u8[9] = [0; 9];
    assert(http2::encode_data_frame_header(1, 5, true, hdr_raw));
    assert(hdr_raw == hdr_grow);

    var hdr_slice: u8[16] = [0; 16];
    let hs_n = http2::encode_data_frame_header_into(hdr_slice[..], 1, 5, true);
    assert(hs_n == 9 && hdr_slice[..9] == hdr_grow[..]);

    var hbuf: u8[9] = [0; 9];
    var iov = core::new_iovec_array();
    assert(http2::encode_data_frame_iov(1, "hello", true, hbuf, iov));
    assert(iov.iovec_count() == 2 && iov.iovec_get(0)[..] == hdr_grow[..] &&
        iov.iovec_get(1)[..] == "hello");

    var empty_hbuf: u8[9] = [0; 9];
    var empty_iov = core::new_iovec_array();
    assert(http2::encode_data_frame_iov(1, "", false, empty_hbuf, empty_iov));
    assert(empty_iov.iovec_count() == 1 && empty_iov.iovec_get(0)[..] == empty_hbuf[..]);

    assert(!http2::encode_data_frame_header(0, 5, true, hdr_raw));
    assert(http2::encode_data_frame_header(1, 0, true, hdr_raw));
}

fn test_quic_binary_addr_and_slice_outputs() {
    let v4: const u8[4] = [127, 0, 0, 1];
    let a4, ok4 = quic::new_wire_addr(v4[..], 4433);
    assert(ok4 && a4.len == 4 && a4.port == 4433);
    var text4: u8[..64] = [];
    assert(quic::wire_addr_to_text(a4, text4) && text4[..] == "127.0.0.1");
    let a4_parsed, ok4p = quic::wire_addr_from_text("127.0.0.1", 4433);
    assert(ok4p && quic::wire_addr_eq(a4, a4_parsed));
    let mapped: const u8[16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 127, 0, 0, 1];
    let a4m, ok4m = quic::new_wire_addr(mapped[..], 4433);
    assert(ok4m && a4m.len == 4 && quic::wire_addr_eq(a4, a4m));
    let raw_mapped = quic::QuicWireAddr { bytes: mapped, len: 16, port: 4433 };
    assert(quic::wire_addr_eq(a4, raw_mapped));
    var text4m: u8[..64] = [];
    assert(quic::wire_addr_to_text(raw_mapped, text4m) && text4m[..] == "127.0.0.1");
    let a4_other, ok4o = quic::new_wire_addr(v4[..], 4434);
    assert(ok4o && !quic::wire_addr_eq(a4, a4_other));

    let v6: const u8[16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01];
    let a6, ok6 = quic::new_wire_addr(v6[..], 443);
    assert(ok6 && a6.len == 16);
    var text6: u8[..64] = [];
    assert(quic::wire_addr_to_text(a6, text6) && text6[..] == "2001:db8::1");
    let _, ok_short = quic::new_wire_addr(v4[..2], 443);
    assert(!ok_short);
    var text_bad: u8[..64] = [];
    let a_bad, ok_bad = quic::wire_addr_from_text("not-an-ip", 443);
    assert(!ok_bad && !quic::wire_addr_to_text(a_bad, text_bad));

    let cfg = quic::QuicEndpointConfig { .. };
    var ep, ok_ep = quic::quic_endpoint_open(cfg);
    assert(ok_ep);
    defer quic::quic_endpoint_close(ep);
    var out_pkt: u8[..1500] = [];
    var out_raw: u8[1500]   = [0; 1500];
    var peer = quic::QuicWireAddr { .. };
    var ip_text: u8[..64] = [];
    var port:    u16      = 0;
    assert(!quic::quic_endpoint_poll_transmit(ep, 1000, out_pkt, ip_text, port));
    assert(quic::quic_endpoint_poll_transmit_into(ep, 1000, out_raw[..], ip_text, port) == 0);
    var out_len: i64 = -1;
    assert(!quic::quic_endpoint_poll_transmit_into(ep, 1000, out_raw[..], out_len, ip_text, port));
    assert(out_len == 0);
    assert(quic::quic_endpoint_poll_transmit_addr_into(ep, 1000, out_raw[..], peer) == 0);
    var out_len2: i64 = -1;
    assert(!quic::quic_endpoint_poll_transmit_addr_into(ep, 1000, out_raw[..], out_len2, peer));
    assert(out_len2 == 0);
    var fin = false;
    assert(quic::quic_endpoint_stream_read_into(ep, 1, 0, out_raw[..], fin) == -1);
    assert(!quic::quic_endpoint_feed_datagram_bin(ep, "x", v4[..], 40001, 1000));
    assert(!quic::quic_endpoint_feed_datagram_addr(ep, "x", a4, 1000));

    let tls_cfg = tls::ClientHandshakeConfig { .. };
    let bad_dial_cid, ok_bad_dial = quic::quic_endpoint_dial_bin(
        ep, v4[..], 0, "\x02h3", tls_cfg, 1000,
    );
    assert(!ok_bad_dial && bad_dial_cid == 0);
    let bad_addr = quic::QuicWireAddr { .. };
    let bad_dial_cid2, ok_bad_dial2 = quic::quic_endpoint_dial_addr(
        ep, bad_addr, "\x02h3", tls_cfg, 1000,
    );
    assert(!ok_bad_dial2 && bad_dial_cid2 == 0);

    var srv = quic::quic_server_open("\x02h3", 4, 30000);
    assert(srv.generation != 0);
    defer quic::quic_server_close(srv);
    assert(!quic::quic_server_poll_transmit(srv, 1000, out_pkt, ip_text, port));
    assert(quic::quic_server_poll_transmit_into(srv, 1000, out_raw[..], ip_text, port) == 0);
    var sout_len: i64 = -1;
    assert(!quic::quic_server_poll_transmit_into(srv, 1000, out_raw[..], sout_len, ip_text, port));
    assert(sout_len == 0);
    assert(quic::quic_server_poll_transmit_addr_into(srv, 1000, out_raw[..], peer) == 0);
    var sout_len2: i64 = -1;
    assert(!quic::quic_server_poll_transmit_addr_into(srv, 1000, out_raw[..], sout_len2, peer));
    assert(sout_len2 == 0);
    assert(quic::quic_server_stream_read_into(srv, 1, 0, out_raw[..], fin) == -1);
    assert(!quic::quic_server_feed_datagram_bin(srv, "x", v4[..], 40001, 1000));
    assert(!quic::quic_server_feed_datagram_addr(srv, "x", a4, 1000));
}

fn main() {
    test_dns_slice_outputs();
    test_http3_slice_outputs();
    test_http2_data_header_and_iov();
    test_quic_binary_addr_and_slice_outputs();
    print("zero_copy_outputs_ok: true\n");
}

// CHECK: zero_copy_outputs_ok: true

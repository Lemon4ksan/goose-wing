// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RUN: goose build -O2 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s
// CHECK: RELEASE_AUDIT_FIXES: OK

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace client = wing_client;
namespace core = wing_core;
namespace http = wing_http;
namespace http3 = wing_http3;
namespace rfc = wing_rfc;

fn test_http3_qpack_ric_peer_capacity() {
    let local_settings = rfc::H3Settings {
        qpack_max_table_capacity: 4096,
        qpack_blocked_streams:    64,
        max_field_section_size:   65536,
        ..
    };
    let peer_settings = rfc::H3Settings {
        qpack_max_table_capacity: 256,
        qpack_blocked_streams:    64,
        max_field_section_size:   65536,
        ..
    };
    var cli = http3::new_client_connection(local_settings);
    defer http3::close_connection(cli);
    cli.peer_settings = peer_settings;
    cli.peer_settings_received = true;
    assert(http3::activate_qpack_dynamic_table(cli, 256));
    assert(cli.qpack_table.max_capacity_bytes == 256);

    var dec = http3::new_qpack_table(256, 64, 0);
    var enc_off: u64 = 0;
    for i in 24 {
        let sid, ok_sid = http3::open_request_stream(cli);
        assert(ok_sid);
        var extra = http::HeaderMap { .. };
        var vbuf: u8[..32] = [];
        let _ = vbuf.try_append("v");
        format(vbuf, i);
        http::set_header(extra, "x-unique-hdr", vbuf[..]);

        var frame: u8[..1024] = [];
        assert(http3::send_request_headers(
            cli, sid, "GET", "https", "", "/", extra, true, frame,
        ));

        while enc_off < (cli.encoder_stream_buf.len as u64) {
            let next_off, qerr = http3::qpack_process_encoder_instruction(
                dec, cli.encoder_stream_buf[..], enc_off,
            );
            assert(qerr == http3::QpackError.None && next_off > enc_off);
            enc_off = next_off;
        }

        var off: u64 = 0;
        let ftype, off1, ok_f = rfc::decode_varint(frame[..], off);
        guard ok_f && ftype == rfc::H3_FRAME_HEADERS else { assert(false); };
        let plen, off2, ok_l = rfc::decode_varint(frame[..], off1);
        guard ok_l && off2 <= (frame.len as u64) && off2 + plen <= (frame.len as u64) else {
            assert(false);
        }
        var fields: http3::HeaderField[..128] = [];
        let qerr = http3::decode_qpack_section(
            dec, frame[off2..off2 + plen], fields, 65536,
        );
        assert(qerr == http3::QpackError.None);
        assert(http3::qpack_ack_section(cli.qpack_table, sid) == http3::QpackError.None);
    }
    assert(cli.qpack_table.insert_count >= 17);
    print("H3_QPACK_RIC_PEER_CAPACITY: OK\n");
}

fn test_http3_205_has_no_content() {
    let settings = rfc::H3Settings { .. };
    var cli = http3::new_client_connection(settings);
    defer http3::close_connection(cli);
    let sid, ok = http3::open_request_stream(cli);
    assert(ok);
    var req_out: u8[..256] = [];
    var empty_h = http::HeaderMap { .. };
    assert(http3::send_request_headers(cli, sid, "GET", "https", "example.com", "/reset", empty_h, true, req_out));

    var resp_qpack: u8[..64] = [0x00, 0x00];
    http3::encode_qpack_field(resp_qpack, ":status", "205");
    var resp_frame: u8[..128] = [];
    assert(http3::encode_headers_frame(resp_frame, resp_qpack[..]));
    assert(http3::handle_stream_data(cli, sid, true, resp_frame[..], false) == rfc::H3_ERR_NO_ERROR);
    var data_frame: u8[..32] = [];
    assert(http3::encode_data_frame(data_frame, "x"));
    let err_data = http3::handle_stream_data(cli, sid, true, data_frame[..], true);
    assert(err_data != rfc::H3_ERR_NO_ERROR);

    var cli2 = http3::new_client_connection(settings);
    defer http3::close_connection(cli2);
    let sid2, ok2 = http3::open_request_stream(cli2);
    assert(ok2);
    var req2: u8[..256] = [];
    assert(http3::send_request_headers(cli2, sid2, "GET", "https", "example.com", "/reset2", empty_h, true, req2));
    var resp2_qpack: u8[..64] = [0x00, 0x00];
    http3::encode_qpack_field(resp2_qpack, ":status", "205");
    http3::encode_qpack_field(resp2_qpack, "content-length", "5");
    var resp2_frame: u8[..128] = [];
    assert(http3::encode_headers_frame(resp2_frame, resp2_qpack[..]));
    assert(http3::handle_stream_data(cli2, sid2, true, resp2_frame[..], true) == rfc::H3_ERR_NO_ERROR);
    print("H3_205_NO_CONTENT: OK\n");
}

fn test_http3_connect_205_tunnel_allows_data() {
    let settings = rfc::H3Settings { .. };
    var cli = http3::new_client_connection(settings);
    defer http3::close_connection(cli);
    let sid, ok = http3::open_request_stream(cli);
    assert(ok);
    var req_out: u8[..512] = [];
    var empty_h = http::HeaderMap { .. };
    assert(http3::send_extended_connect_request(
        cli, sid, "https", "example.com", "/tunnel", "websocket", empty_h, false, req_out,
    ));
    var resp_qpack: u8[..64] = [0x00, 0x00];
    http3::encode_qpack_field(resp_qpack, ":status", "205");
    var resp_frame: u8[..128] = [];
    assert(http3::encode_headers_frame(resp_frame, resp_qpack[..]));
    assert(http3::handle_stream_data(cli, sid, true, resp_frame[..], false) == rfc::H3_ERR_NO_ERROR);
    let s_idx, found = http3::find_stream_idx(cli, sid);
    assert(found && s_idx >= 0 && cli.streams[s_idx].connect_tunnel_open);

    var data_frame: u8[..32] = [];
    assert(http3::encode_data_frame(data_frame, "tun"));
    assert(http3::handle_stream_data(cli, sid, true, data_frame[..], false) == rfc::H3_ERR_NO_ERROR);
    assert(cli.streams[s_idx].received_body[..] == "tun");
    print("H3_CONNECT_205_TUNNEL: OK\n");
}

fn test_client_repr_digest_covers_encoded_bytes() {
    var gz: u8[>..] = [];
    assert(core::gzip_compress("repr-digest-payload", gz));
    var digest_wire:  u8[..128] = [];
    var digest_plain: u8[..128] = [];
    assert(http::format_digest_field_value("sha-256", gz[..], digest_wire));
    assert(http::format_digest_field_value("sha-256", "repr-digest-payload", digest_plain));

    var cli = client::new_client("https://api.example.com");
    cli.auto_decompress = true;
    cli.strict_content_decoding = true;
    cli.verify_content_digest = true;

    var ok_route = client::MockExchange { status_code: 200, .. };
    let _ = ok_route.method.try_set("GET");
    let _ = ok_route.pattern_url.try_set("https://api.example.com/encoded");
    client::add_mock_header(ok_route, "Content-Encoding", "gzip");
    client::add_mock_header(ok_route, "Repr-Digest", digest_wire[..]);
    let _ = ok_route.body.try_set(gz[..]);
    let _ = cli.mock_routes.try_push(ok_route);

    var bad_route = client::MockExchange { status_code: 200, .. };
    let _ = bad_route.method.try_set("GET");
    let _ = bad_route.pattern_url.try_set("https://api.example.com/plain-digest");
    client::add_mock_header(bad_route, "Content-Encoding", "gzip");
    client::add_mock_header(bad_route, "Repr-Digest", digest_plain[..]);
    let _ = bad_route.body.try_set(gz[..]);
    let _ = cli.mock_routes.try_push(bad_route);

    let req1 = http::new_request("GET", "https://api.example.com/encoded");
    let resp1, err1 = client::execute_request(cli, req1);
    assert(http::ok(err1) && resp1.status_code == 200 && resp1.body[..] == "repr-digest-payload");

    let req2 = http::new_request("GET", "https://api.example.com/plain-digest");
    let _, err2 = client::execute_request(cli, req2);
    assert(!http::ok(err2) && err2.code == 502);
    print("CLIENT_REPR_DIGEST_ENCODED: OK\n");
}

fn test_http3_webtransport_bidi_session_validation() {
    let settings = rfc::H3Settings {
        enable_connect_protocol: 1,
        enable_webtransport:     1,
        ..
    };
    var cli = http3::new_client_connection(settings);
    defer http3::close_connection(cli);
    cli.peer_settings = settings;
    cli.peer_settings_received = true;
    let sid, ok = http3::open_request_stream(cli);
    assert(ok && sid == 0);
    var req_frame: u8[..512] = [];
    var empty_h = http::HeaderMap { .. };
    assert(http3::send_extended_connect_request(
        cli, sid, "https", "example.com", "/wt", "webtransport", empty_h, false, req_frame,
    ));

    // A server stream may arrive before the CONNECT response; pending sessions stay valid.
    var wt_pending: u8[..32] = [];
    assert(http3::encode_wt_bidi_stream_header(wt_pending, 0));
    assert(wt_pending.try_append("hi"));
    assert(http3::handle_stream_data(cli, 1, true, wt_pending[..], false) == rfc::H3_ERR_NO_ERROR);
    assert(cli.state != http3::ConnState.Closed);
    let s1, found1 = http3::find_stream_idx(cli, 1);
    assert(found1 && s1 >= 0 && cli.streams[s1].received_body[..] == "hi");

    var resp_qpack: u8[..64] = [0x00, 0x00];
    http3::encode_qpack_field(resp_qpack, ":status", "200");
    var resp_frame: u8[..128] = [];
    assert(http3::encode_headers_frame(resp_frame, resp_qpack[..]));
    assert(http3::handle_stream_data(cli, sid, true, resp_frame[..], false) == rfc::H3_ERR_NO_ERROR);

    var wt_ok: u8[..32] = [];
    assert(http3::encode_wt_bidi_stream_header(wt_ok, 0));
    assert(wt_ok.try_append("ok"));
    assert(http3::handle_stream_data(cli, 5, true, wt_ok[..], false) == rfc::H3_ERR_NO_ERROR);
    let s5, found5 = http3::find_stream_idx(cli, 5);
    assert(found5 && s5 >= 0 && cli.streams[s5].received_body[..] == "ok");

    var wt_bad: u8[..32] = [];
    assert(http3::encode_wt_bidi_stream_header(wt_bad, 9));
    assert(wt_bad.try_append("x"));
    let err_bad = http3::handle_stream_data(cli, 9, true, wt_bad[..], false);
    assert(err_bad != rfc::H3_ERR_NO_ERROR);

    var cli2 = http3::new_client_connection(settings);
    defer http3::close_connection(cli2);
    cli2.peer_settings = settings;
    cli2.peer_settings_received = true;
    let sid2, ok2 = http3::open_request_stream(cli2);
    assert(ok2 && sid2 == 0);
    var req2: u8[..512] = [];
    assert(http3::send_extended_connect_request(
        cli2, sid2, "https", "example.com", "/wt2", "webtransport", empty_h, false, req2,
    ));
    var wt_unknown: u8[..32] = [];
    assert(http3::encode_wt_bidi_stream_header(wt_unknown, 24));
    assert(wt_unknown.try_append("x"));
    assert(http3::handle_stream_data(cli2, 5, true, wt_unknown[..], false) != rfc::H3_ERR_NO_ERROR);
    print("H3_WEBTRANSPORT_BIDI_SESSION: OK\n");
}

fn test_etag_altsvc_and_header_remove() {
    assert(!http::is_strong_etag_validator("\"a\"b\""));
    assert(http::is_strong_etag_validator("\"abc\""));
    assert(!http::is_strong_etag_validator("W/\"abc\""));

    var cache = http::AltSvcCache { .. };
    http::update(cache, "example.com:443", "h3=\":443\"; ma=3600", 1000);
    var ep = http::AltSvcEndpoint { .. };
    assert(http::lookup_h3(cache, "example.com:443", 1001, ep));
    http::update(cache, "example.com:443", "clear, h3=\":443\"; ma=3600", 1002);
    assert(!http::lookup_h3(cache, "example.com:443", 1003, ep));
    http::update(cache, "example.com:443", "h3=\":443\"; ma=3600", 1004);
    assert(http::lookup_h3(cache, "example.com:443", 1005, ep));
    http::update(cache, "example.com:443", "h3=\":443\"; ma=3600, clear", 1006);
    assert(!http::lookup_h3(cache, "example.com:443", 1007, ep));

    assert(http::hash_header_name("x-2uail2gm") == http::hash_header_name("x-yzsz4ngb"));
    var map = http::HeaderMap { .. };
    var arena = http::OverflowArena { .. };
    var big_val: u8[9000] = ['v'; 9000];
    assert(http::append_header_spill(map, arena, "x-2uail2gm", big_val[..]));
    assert(map.entries.len == 1 && map.entries[0].reserved == http::HEADER_SRC_ARENA);
    assert(!http::remove_header(map, "x-yzsz4ngb"));
    assert(http::has_header_spill(map, arena, "x-2uail2gm"));
    assert(http::remove_header_spill(map, arena, "x-2uail2gm"));
    assert(!http::has_header_spill(map, arena, "x-2uail2gm"));
    print("ETAG_ALTSVC_AND_HEADER_REMOVE: OK\n");
}

fn main() {
    test_http3_qpack_ric_peer_capacity();
    test_http3_205_has_no_content();
    test_http3_connect_205_tunnel_allows_data();
    test_client_repr_digest_covers_encoded_bytes();
    test_http3_webtransport_bidi_session_validation();
    test_etag_altsvc_and_header_remove();
    print("RELEASE_AUDIT_FIXES: OK\n");
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// High-level HTTP verbs, streaming uploads/downloads, and realtime protocol sessions (WebSocket, SSE, MASQUE).
namespace wing_client;

import std;
import core;
import rfc.http;
import http.request;
import http.response;
import http.headers;
import client.stream;
import client.response_stream;
import realtime.websocket;
import realtime.sse;
import realtime.webtransport;
import net.masque;
import client.client;
import client.session.exec;
import .response_stream_internal;
import .realtime_internal;
import .stage_bricks_internal;

namespace client_internal = wing_client_internal;
namespace core = wing_core;
namespace http = wing_http;
namespace net = wing_net;
namespace realtime = wing_realtime;
namespace rfc = wing_rfc;

// ---- high-level dispatch entry points --------------------------------------

fn do(session: Session&, req: const http::Request&) -> http::Response, http::Error {
    return execute_request(session, req);
}

// Dispatches `req` spilling oversized (> 8 KB, up to 64 KB) response headers into caller-owned `out_arena`.
fn do_with_arena(
    session:   Session&,
    req:       const http::Request&,
    out_arena: http::OverflowArena&,
) -> http::Response, http::Error {
    return execute_request_with_arena(session, req, out_arena);
}

// Last-mile closure overload: clones `req`, applies `F(&copy_req)`, and dispatches.
fn do<F: fn(http::Request&)>(session: Session&, req: const http::Request&) -> http::Response, http::Error {
    var modified = copy(req);
    F(&modified);
    return do(session, modified);
}

// ---- okhttp/tower-style interceptor execution ------------------------------

struct InterceptorChain {
    request:         http::Request&,
    response:        http::Response&,
    err:             http::Error = http::Error { .. },
    proceeded:       bool        = false,
    short_circuited: bool        = false,
}

fn proceed(chain: InterceptorChain&, session: Session&) {
    chain.proceeded = true;
    let resp, err = execute_request(session, chain.request);
    chain.response = copy(resp);
    chain.err = err;
}

fn do_intercepted<F: fn(InterceptorChain&, Session&)>(
    session: Session&,
    req:     const http::Request&,
) -> http::Response, http::Error {
    var req_copy = copy(req);
    var resp = http::Response { .. };
    var chain = InterceptorChain {
        request:  req_copy,
        response: resp,
        ..
    };
    F(&chain, &session);
    if !chain.proceeded && !chain.short_circuited {
        proceed(chain, session);
    }
    return copy(chain.response), chain.err;
}

// ---- express verbs ---------------------------------------------------------

fn get(session: Session&, url: const u8[:]) -> http::Response, http::Error {
    let req = http::new_request("GET", url);
    return do(session, req);
}

fn get<F: fn(http::Request&)>(session: Session&, url: const u8[:]) -> http::Response, http::Error {
    var req = http::new_request("GET", url);
    F(&req);
    return do(session, req);
}

fn post<F: fn(http::Request&)>(session: Session&, url: const u8[:]) -> http::Response, http::Error {
    var req = http::new_request("POST", url);
    F(&req);
    return do(session, req);
}

fn put<F: fn(http::Request&)>(session: Session&, url: const u8[:]) -> http::Response, http::Error {
    var req = http::new_request("PUT", url);
    F(&req);
    return do(session, req);
}

fn delete(session: Session&, url: const u8[:]) -> http::Response, http::Error {
    let req = http::new_request("DELETE", url);
    return do(session, req);
}

fn delete<F: fn(http::Request&)>(session: Session&, url: const u8[:]) -> http::Response, http::Error {
    var req = http::new_request("DELETE", url);
    F(&req);
    return do(session, req);
}

// Executes an HTTP QUERY request (RFC 10008 Section 2).
// Servers MUST fail the request if Content-Type is missing or inconsistent.
fn query(
    session:      Session&,
    url:          const u8[:],
    body:         const u8[:],
    content_type: const u8[:],
) -> http::Response, http::Error {
    var req = http::new_query(url, body, content_type);
    return do(session, req);
}

fn query<F: fn(http::Request&)>(
    session:      Session&,
    url:          const u8[:],
    body:         const u8[:],
    content_type: const u8[:],
) -> http::Response, http::Error {
    var req = http::new_query(url, body, content_type);
    F(&req);
    return do(session, req);
}

// ---- chunked uploads and download streaming --------------------------------

fn post_chunked<F: fn(ChunkWriter&)>(session: Session&, url: const u8[:]) -> http::Response, http::Error {
    var writer = ChunkWriter { .. };
    F(&writer);
    finish_chunk_writer(writer);

    var req = http::new_request("POST", url);
    http::set_header(req, "Transfer-Encoding", "chunked");
    req.body_prechunked = true;
    req.body.append(writer.buffer[..]);
    req.rewindable = true;
    return do(session, req);
}

fn execute_file_upload(
    session:   Session&,
    req:       const http::Request&,
    file_path: const u8[:],
) -> http::Response, http::Error {
    guard session.mock_routes.len > 0 else {
        return client_internal::execute_file_upload_internal(session, req, file_path);
    }
    let mf, ok_mf = core::mmap_file_open(file_path);
    guard ok_mf else {
        return http::Response { .. }, http::make_error(
            rfc::STATUS_BAD_REQUEST, "file", "failed to open upload file",
        );
    }
    defer core::mmap_file_close(mf);
    guard mf.size <= 16777216 else {
        return http::Response { .. }, http::make_error(
            rfc::STATUS_BAD_REQUEST, "file", "mock upload file exceeds 16 MiB limit",
        );
    }
    var mreq = copy(req);
    var buf: u8[32768] = [0; 32768];
    var off: u64       = 0;
    while off < mf.size {
        let want = min(mf.size - off, 32768) as i64;
        guard want > 0 && want <= buf.len else { break; }
        let got, ok_r = core::mmap_file_read(mf, off, buf[..want]);
        guard ok_r && got > 0 && got <= want else {
            return http::Response { .. }, http::make_error(
                rfc::STATUS_BAD_REQUEST, "file", "failed reading mock upload file",
            );
        }
        mreq.body.append(buf[..got]);
        off += got as! u64;
    }
    return do(session, mreq);
}

fn download_stream_mock<F: fn(const StreamProgress&)>(
    session:    Session&,
    url:        const u8[:],
    chunk_size: i64,
    out_body:   u8[>..]&,
    out_resp:   http::Response&,
) -> http::Error {
    var err = http::Error { .. };
    out_resp, err = get(session, url);
    guard http::ok(err) else { return err; }
    out_body.clear();
    var reader = new_stream_reader(out_resp);
    var chunk_buf: u8[>..] = [];
    loop {
        let st, is_eof = read_chunk(reader, chunk_size, chunk_buf);
        if st == StreamReadStatus.Error {
            out_body.clear();
            return http::make_error(
                rfc::STATUS_BAD_GATEWAY, "stream", "chunked stream decode failure", http::ErrorKind.Stream,
            );
        }
        if st == StreamReadStatus.Data {
            out_body.append(chunk_buf[..]);
            let p = stream_progress(reader);
            F(&p);
        }
        if is_eof || st == StreamReadStatus.Eof { break; }
    }
    copy_trailers_to_response(reader, out_resp);
    return http::Error { .. };
}

fn download_stream_decoded_live<F: fn(const StreamProgress&)>(
    session:   Session&,
    req:       const http::Request&,
    stream:    ResponseStream&,
    sig:       const AbortSignal&,
    eff_chunk: i64,
    out_body:  u8[>..]&,
    out_resp:  http::Response&,
) -> http::Error {
    var scratch: u8[..65536] = [];
    scratch.resize(65536, 0);
    out_resp.body.clear();
    loop {
        let n, st = read_response_stream_chunk(session, stream, scratch[..], sig);
        if st == ResponseStreamReadStatus.Error || st == ResponseStreamReadStatus.Aborted {
            out_resp.body.clear();
            return http::make_error(
                rfc::STATUS_BAD_GATEWAY, "stream", "live response stream read failure", http::ErrorKind.Stream,
            );
        }
        if st == ResponseStreamReadStatus.Data && n > 0 && n <= scratch.len {
            out_resp.body.append(scratch[..n]);
        }
        if st == ResponseStreamReadStatus.Eof { break; }
    }
    http::copy_headers(stream.trailers, out_resp.trailers);
    var dec_err = http::Error { .. };
    guard client_internal::decode_stream_egress_body(session, req, out_resp, dec_err) else {
        out_resp.body.clear();
        return if !http::ok(dec_err) {
            dec_err
        } else {
            http::make_error(rfc::STATUS_BAD_GATEWAY, "protocol", "response egress decode failed")
        };
    }
    out_body.clear();
    let total = out_resp.body.len;
    var off: i64 = 0;
    while off < total {
        let end_off = min(off + eff_chunk, total);
        guard end_off > off && end_off <= total else { break; }
        out_body.append(out_resp.body[off..end_off]);
        off = end_off;
        let p = StreamProgress {
            bytes_processed: off as! u64,
            total_bytes:     total,
            percent:         min(100.0, ((off as f64) * 100.0) / (total as f64)),
            is_finished:     off >= total,
        };
        F(&p);
    }
    out_resp.body.clear();
    return http::Error { .. };
}

fn download_stream<F: fn(const StreamProgress&)>(
    session:    Session&,
    url:        const u8[:],
    chunk_size: i64,
    out_body:   u8[>..]&,
) -> http::Response, http::Error {
    var resp = http::Response { .. };
    if session.mock_routes.len > 0 || session.has_invalid_sig_config || session.sig_public_key.len > 0 {
        let m_err = download_stream_mock(session, url, chunk_size, out_body, resp) { p => F(&p); };
        return resp, m_err;
    }

    var req = http::new_get(url);
    var sig = AbortSignal { .. };
    var stream = ResponseStream { .. };
    let open_err = open_response_stream(session, req, sig, stream);
    resp.status_code = stream.status_code;
    resp.protocol = copy(stream.protocol);
    resp.effective_url = copy(stream.effective_url);
    resp.headers = copy(stream.headers);
    guard http::ok(open_err) else { return resp, open_err; }
    defer close_response_stream(session, stream);

    let eff_chunk = min(max(chunk_size, 1), 65536);
    let ce = http::get_header(stream.headers, "Content-Encoding").trim_lws();
    let needs_egress = (session.auto_decompress && ce.len > 0 && !ce.eq_ascii_fold("identity")) ||
        session.strict_content_decoding || session.verify_content_digest;
    if needs_egress {
        let d_err = download_stream_decoded_live(session, req, stream, sig, eff_chunk, out_body, resp) { p =>
            F(&p);
        };
        return resp, d_err;
    }

    out_body.clear();
    var scratch: u8[..65536] = [];
    scratch.resize(eff_chunk, 0);
    loop {
        let n, st = read_response_stream_chunk(session, stream, scratch[..], sig);
        if st == ResponseStreamReadStatus.Error || st == ResponseStreamReadStatus.Aborted {
            out_body.clear();
            return resp, http::make_error(
                rfc::STATUS_BAD_GATEWAY, "stream", "live response stream read failure", http::ErrorKind.Stream,
            );
        }
        if st == ResponseStreamReadStatus.Data && n > 0 && n <= scratch.len {
            out_body.append(scratch[..n]);
            let delivered = out_body.len as! u64;
            let has_pending = stream.decoded_pos >= 0 && stream.decoded_pos < stream.decoded_buf.len;
            let done = !has_pending && (stream.completed ||
                (stream.content_length >= 0 && (delivered as i64) >= stream.content_length));
            let pct = if stream.content_length > 0 {
                min(100.0, ((delivered as f64) * 100.0) / (stream.content_length as f64))
            } else {
                0.0
            };
            let p = StreamProgress {
                bytes_processed: delivered,
                total_bytes:     stream.content_length,
                percent:         pct,
                is_finished:     done,
            };
            F(&p);
        }
        if st == ResponseStreamReadStatus.Eof {
            break;
        }
    }
    http::copy_headers(stream.trailers, resp.trailers);
    return resp, http::Error { .. };
}

// ---- realtime & streaming (WebSocket, SSE) ---------------------------------

// Checks whether a comma-separated header value contains the target token (case-insensitive).
//
// Example:
//   hdr = "gzip, deflate, br", token = "deflate"
//   returns: true
fn header_has_token(hdr: const u8[:], token: const u8[:]) -> bool {
    var offset: i64 = 0;
    loop {
        guard offset >= 0 && offset < hdr.len else { break; }
        let comma = hdr[offset..].index_of_byte(',');
        let token_end = if comma >= 0 { offset + comma } else { hdr.len };
        guard token_end >= offset && token_end <= hdr.len else { break; }
        if hdr[offset..token_end].trim_lws().eq_ascii_fold(token) {
            return true;
        }
        offset = token_end + 1;
    }
    return false;
}

// Initiates a WebSocket connection with automatic RFC 6455 handshake negotiation.
fn ws(session: Session&, url: const u8[:]) -> realtime::WebSocketSession, http::Response, http::Error {
    var client_key: u8[..32] = [];
    var req, ok_req = client_internal::prepare_ws_upgrade_request(session, url, client_key);
    guard ok_req else {
        return realtime::new_websocket_session(true),
            http::Response { .. },
            http::make_error(rfc::STATUS_INTERNAL_SERVER_ERROR, "websocket_handshake", "CSPRNG failure generating WebSocket key");
    }
    return client_internal::ws_perform_handshake(session, req, client_key[..]);
}

// Initiates a WebSocket connection with custom request configuration.
fn ws<F: fn(http::Request&)>(
    session: Session&,
    url:     const u8[:],
) -> realtime::WebSocketSession, http::Response, http::Error {
    var client_key: u8[..32] = [];
    var req, ok_req = client_internal::prepare_ws_upgrade_request(session, url, client_key);
    guard ok_req else {
        return realtime::new_websocket_session(true),
            http::Response { .. },
            http::make_error(rfc::STATUS_INTERNAL_SERVER_ERROR, "websocket_handshake", "CSPRNG failure generating WebSocket key");
    }
    F(&req);
    let eff_key = http::header(req, "Sec-WebSocket-Key");
    return client_internal::ws_perform_handshake(session, req, if eff_key.len > 0 { eff_key } else { client_key[..] });
}

fn is_sse_content_type(ct: const u8[:]) -> bool {
    guard ct.len >= 17 && ct.starts_with_fold("text/event-stream") else { return false; }
    return ct.len == 17 || ct[17] == ';' || ct[17] == ' ' || ct[17] == '\t';
}

// Initiates a Server-Sent Events (SSE) stream subscription per W3C EventSource.
fn sse(session: Session&, url: const u8[:]) -> realtime::SseSubscription, http::Response, http::Error {
    var sub = realtime::new_sse_subscription(url);
    var req = http::new_request("GET", url);
    sub.prepare_request(req);
    return client_internal::sse_perform_connect(session, sub, req);
}

// Initiates an SSE stream subscription with custom request configuration.
fn sse<F: fn(http::Request&)>(
    session: Session&,
    url:     const u8[:],
) -> realtime::SseSubscription, http::Response, http::Error {
    var sub = realtime::new_sse_subscription(url);
    var req = http::new_request("GET", url);
    sub.prepare_request(req);
    F(&req);
    return client_internal::sse_perform_connect(session, sub, req);
}

// ---- masque connect-udp & connect-ip tunnels (rfc 9298, rfc 9484) -----------

fn connect_udp(
    session:       Session&,
    proxy_url:     const u8[:],
    target_host:   const u8[:],
    target_port:   u16,
    stream_id:     u64  = 0,
    use_datagrams: bool = true,
) -> net::MasqueTunnelSession, http::Response, http::Error {
    var enc_host: u8[..128] = [];
    guard client_internal::encode_masque_target_host(target_host, enc_host) else {
        var bad_tun = net::MasqueTunnelSession { state: net::MasqueTunnelState.Failed, .. };
        return bad_tun, http::Response { .. }, http::make_error(
            rfc::STATUS_BAD_REQUEST, "masque", "target_host exceeds capacity",
        );
    }
    var tunnel = net::new_connect_udp_tunnel(proxy_url, enc_host[..], target_port, stream_id, use_datagrams);
    guard enc_host.len > 0 && enc_host.len <= 128 && target_port > 0 else {
        tunnel.state = net::MasqueTunnelState.Failed;
        return tunnel, http::Response { .. }, http::make_error(
            rfc::STATUS_BAD_REQUEST, "masque", "proxy_url exceeds capacity",
        );
    }
    return client_internal::execute_masque_connect(session, tunnel, proxy_url, "proxy rejected CONNECT-UDP");
}

fn connect_ip(
    session:       Session&,
    proxy_url:     const u8[:],
    stream_id:     u64  = 0,
    use_datagrams: bool = true,
) -> net::MasqueTunnelSession, http::Response, http::Error {
    var tunnel = net::new_connect_ip_tunnel(proxy_url, stream_id, use_datagrams);
    return client_internal::execute_masque_connect(session, tunnel, proxy_url, "proxy rejected CONNECT-IP");
}

fn ws_send_text(session: Session&, ws_sess: realtime::WebSocketSession&, text: const u8[:]) -> bool {
    return client_internal::ws_live_send_op(session, ws_sess, 1, text);
}

fn ws_send_binary(session: Session&, ws_sess: realtime::WebSocketSession&, data: const u8[:]) -> bool {
    return client_internal::ws_live_send_op(session, ws_sess, 2, data);
}

fn ws_recv(
    session:     Session&,
    ws_sess:     realtime::WebSocketSession&,
    out_opcode:  u8&,
    out_payload: u8[>..]&,
) -> bool {
    return client_internal::ws_live_recv_op(session, ws_sess, out_opcode, out_payload);
}

fn ws_close_session(
    session: Session&,
    ws_sess: realtime::WebSocketSession&,
    code:    u16         = 1000,
    reason:  const u8[:] = "",
) {
    client_internal::ws_live_close_op(session, ws_sess, code, reason);
}

fn sse_read_events<E>(session: Session&, sub: realtime::SseSubscription&, out_events: E&) -> bool {
    return client_internal::sse_live_read_events(session, sub, out_events);
}

fn sse_close_subscription(session: Session&, sub: realtime::SseSubscription&) {
    guard sub.handle_id > 0 || sub.connected else { return; }
    client_internal::sse_live_close(session, sub);
}

fn masque_send_capsule(session: Session&, tunnel: const net::MasqueTunnelSession&, data: const u8[:]) -> bool {
    guard data.len > 0 && tunnel.stream_id > 0 else { return false; }
    return client_internal::masque_live_send_capsule(session, tunnel, data);
}

fn masque_recv_capsule(session: Session&, tunnel: const net::MasqueTunnelSession&, out_buf: u8[>..]&) -> bool {
    guard tunnel.stream_id > 0 else {
        out_buf.clear();
        return false;
    }
    return client_internal::masque_live_recv_capsule(session, tunnel, out_buf);
}

fn masque_close_tunnel(session: Session&, tunnel: net::MasqueTunnelSession&) {
    guard tunnel.stream_id > 0 || tunnel.state != net::MasqueTunnelState.Closed else { return; }
    client_internal::masque_live_close(session, tunnel);
}

fn connect_webtransport(
    session: Session&,
    url:     const u8[:],
    origin:  const u8[:] = "",
) -> realtime::WebTransportSession, http::Response, http::Error {
    guard url.len > 0 else {
        return realtime::WebTransportSession { .. }, http::Response { .. }, http::make_error(
            rfc::STATUS_BAD_REQUEST, "webtransport", "empty WebTransport URL",
        );
    }
    return client_internal::wt_live_connect(session, url, origin);
}

fn webtransport_pump_capsules(wt: realtime::WebTransportSession&) -> bool {
    guard wt.is_active && wt.handle_id > 0 else { return false; }
    return client_internal::wt_live_pump_capsules(wt);
}

fn webtransport_close(wt: realtime::WebTransportSession&) {
    guard wt.is_active || wt.handle_id > 0 else { return; }
    client_internal::wt_live_close(wt);
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === WebTransport over HTTP/3 & QUIC Datagrams ===
//
// Module map:
//   handshake -> format_webtransport_connect_{request,response} / handle_webtransport_response
//   wire      -> {encode,decode}_webtransport_{uni,bidi}_stream_header / *_datagram / *_close_session
//   demux     -> register_webtransport_session / demux_webtransport_stream / close_*_session
//
// Usage:
//   var demux = realtime::WebTransportDemuxer { .. };
//   let _ = realtime::register_webtransport_session(demux, 4);
//   let ok = realtime::demux_webtransport_stream(demux, 8, wire, false, out_stream);

// W3C / IETF draft-ietf-webtrans-http3-16 (WebTransport over HTTP/3)
// and RFC 9221 (An Unreliable Datagram Extension to QUIC).
// Implements extended CONNECT session bootstrapping (:protocol = webtransport),
// HTTP/3 settings negotiation, unidirectional (0x54) and bidirectional (0x41) stream framing,
// unreliable datagram framing, HTTP/3 error code translation, and session capsules (draft-16 Section 8).
namespace wing_realtime;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import rfc.http;
import rfc.h3_quic;
import security.cors;
import http.request;
import http.response;
import .internal;
import .pubsub_wt_internal;

namespace core = wing_core;
namespace http = wing_http;
namespace realtime_internal = wing_realtime_internal;
namespace rfc = wing_rfc;
namespace security = wing_security;

// ---- WebTransport Session & Framing Types (draft-16) ---------------------

struct WebTransportSession {
    session_id:        u64        = 0,
    handle_id:         u64        = 0,
    is_active:         bool       = false,
    is_draining:       bool       = false,
    close_code:        u32        = 0,
    close_reason:      u8[..1024] = [],
    max_sessions:      u64        = 16,
    datagrams_enabled: bool       = true,
}

struct WebTransportDatagram {
    session_id: u64        = 0,
    payload:    u8[..1500] = [],
}

struct WebTransportUniStreamHeader {
    session_id: u64 = 0,
    header_len: i64 = 0,
}

struct WebTransportBidiStreamHeader {
    session_id: u64 = 0,
    header_len: i64 = 0,
}

struct WebTransportCloseSession {
    error_code: u32        = 0,
    reason:     u8[..1024] = [],
}

struct WebTransportStreamReset {
    stream_id:  u64 = 0,
    error_code: u32 = 0,
}

struct WebTransportStreamStopSending {
    stream_id:  u64 = 0,
    error_code: u32 = 0,
}

// ---- Session Initiation (Extended CONNECT :protocol = webtransport) ------

// Formats an HTTP/3 Extended CONNECT request to open a WebTransport session (RFC 9220 & draft-16).
fn format_webtransport_connect_request(
    req:        http::Request&,
    url_target: const u8[:],
    origin:     const u8[:] = "",
) {
    let _ = req.method.try_set("CONNECT");
    let copy_len = min(url_target.len, req.url.cap);
    guard copy_len >= 0 && copy_len <= url_target.len else { return; }
    let _ = req.url.try_set(url_target[..copy_len]);

    // RFC 8441 / RFC 9220 / WebTransport draft-16:
    // :protocol = webtransport
    http::set_header(req, ":method", "CONNECT");
    http::set_header(req, ":protocol", rfc::WEBTRANSPORT_PROTOCOL);
    http::set_header(req, "sec-webtransport-http3-draft", "draft16");
    http::set_header(req, rfc::MASQUE_CAPSULE_HEADER, rfc::MASQUE_CAPSULE_VALUE);

    let view, err = url::parse_view(url_target);
    if url::is_ok(err) && view.valid {
        http::set_header(req, ":scheme", view.scheme);
        if view.host.len > 0 {
            var auth_buf: u8[..512] = [];
            let _ = auth_buf.try_append(view.host);
            if view.port > 0 {
                var port_buf: u8[..16] = [];
                format(port_buf, view.port);
                let _ = auth_buf.try_push(':');
                let _ = auth_buf.try_append(port_buf[..]);
            }
            http::set_header(req, ":authority", auth_buf[..]);
        }
        var path_buf: u8[..1024] = [];
        let _ = path_buf.try_append(if view.pathname.len > 0 { view.pathname } else { "/" });
        if view.search.len > 0 {
            if view.search[0] != '?' {
                let _ = path_buf.try_push('?');
            }
            let _ = path_buf.try_append(view.search);
        }
        http::set_header(req, ":path", path_buf[..]);
    }
    if origin.len > 0 {
        http::set_header(req, "Origin", origin);
    }
}

// Validates an incoming HTTP request Origin against a configured Origin allowlist policy.
fn validate_webtransport_origin(
    req:    const http::Request&,
    policy: const security::CorsPolicy&,
) -> bool {
    var origin:       const u8[:] = req.headers.raw_buf[..0];
    var origin_count: i64         = 0;
    for &e in req.headers.entries {
        guard req.headers.entry_name(e).eq_ascii_fold(rfc::HEADER_ORIGIN) else { continue; }
        origin_count += 1;
        guard origin_count == 1 else { return false; }
        origin = req.headers.entry_value(e).trim_lws();
    }
    guard origin_count == 1
        && !origin.contains_byte(',')
        && !origin.contains_byte(' ')
        && !origin.contains_byte('\t') else {
        return false;
    }
    return security::is_origin_allowed(policy, origin);
}

// Validates whether an incoming HTTP request is an Extended CONNECT WebTransport request.
fn is_webtransport_connect_request(req: const http::Request&) -> bool {
    if req.method[..] != "CONNECT" { return false; }
    if !req.has_header(":protocol") { return false; }
    if req.header(":protocol") != rfc::WEBTRANSPORT_PROTOCOL { return false; }
    for &e in req.headers.entries {
        if rfc::is_connection_specific_header(http::entry_name(req.headers, e)) {
            return false;
        }
    }
    let view, err = url::parse_view(req.url[..]);
    if !url::is_ok(err) || !view.valid { return false; }
    return view.scheme.eq_ascii_fold("https") && view.host.len > 0 && view.pathname.len > 0;
}

// Formats an HTTP/3 response accepting a WebTransport session.
fn format_webtransport_connect_response(res: http::Response&) {
    res.status_code = rfc::STATUS_OK;
    http::set_header(res, "sec-webtransport-http3-draft", "draft16");
    http::set_header(res, rfc::MASQUE_CAPSULE_HEADER, rfc::MASQUE_CAPSULE_VALUE);
}

// Validates an incoming Extended CONNECT WebTransport request against an Origin policy,
// populating `out_res` with 200 OK on acceptance or 400/403 on rejection.
fn accept_webtransport_connect_request(
    req:     const http::Request&,
    out_res: http::Response&,
    policy:  const security::CorsPolicy&,
) -> bool {
    guard is_webtransport_connect_request(req) else {
        out_res.status_code = rfc::STATUS_BAD_REQUEST;
        return false;
    }
    if policy.allowed_origins.len > 0 || policy.reject_non_matching_origin {
        guard validate_webtransport_origin(req, policy) else {
            out_res.status_code = rfc::STATUS_FORBIDDEN;
            return false;
        }
    }
    format_webtransport_connect_response(out_res);
    return true;
}

// Validates an incoming Extended CONNECT WebTransport request without an Origin allowlist.
fn accept_webtransport_connect_request(
    req:     const http::Request&,
    out_res: http::Response&,
) -> bool {
    guard is_webtransport_connect_request(req) else {
        out_res.status_code = rfc::STATUS_BAD_REQUEST;
        return false;
    }
    format_webtransport_connect_response(out_res);
    return true;
}

// Checks whether both HTTP/3 endpoints negotiated Extended CONNECT, H3 datagrams, and WebTransport (draft-16 §3.1).
// Callers must also verify QUIC datagram transport-parameter support (`max_datagram_frame_size > 0`) on the connection.
fn is_webtransport_negotiated(
    local_settings:            const rfc::H3Settings&,
    peer_settings:             const rfc::H3Settings&,
    quic_datagrams_negotiated: bool = true,
) -> bool {
    return quic_datagrams_negotiated &&
        local_settings.enable_connect_protocol > 0 &&
        peer_settings.enable_connect_protocol > 0 &&
        local_settings.h3_datagram > 0 &&
        peer_settings.h3_datagram > 0 &&
        local_settings.enable_webtransport > 0 &&
        peer_settings.enable_webtransport > 0;
}

// Returns the negotiated concurrent WebTransport session cap across local and peer HTTP/3 settings.
fn effective_webtransport_max_sessions(
    local_settings:            const rfc::H3Settings&,
    peer_settings:             const rfc::H3Settings&,
    quic_datagrams_negotiated: bool = true,
) -> u64 {
    guard is_webtransport_negotiated(local_settings, peer_settings, quic_datagrams_negotiated) else { return 0; }
    let local_cap = if local_settings.webtransport_max_sessions > 0 {
        local_settings.webtransport_max_sessions
    } else {
        1
    };
    let peer_cap = if peer_settings.webtransport_max_sessions > 0 {
        peer_settings.webtransport_max_sessions
    } else {
        1
    };
    return min(local_cap, peer_cap);
}

// Validates whether server response accepts the WebTransport session.
// Invariant(wt-response-reset): Resets is_draining, close_code, and close_reason on accepted 2xx
// response and rejects body-bearing headers; removing leaves reopened sessions stuck draining.
fn handle_webtransport_response(session: WebTransportSession&, res: const http::Response&) -> bool {
    let status_ok = res.status_code >= rfc::STATUS_OK && res.status_code < 300 &&
        res.status_code != rfc::STATUS_NO_CONTENT &&
        res.status_code != rfc::STATUS_RESET_CONTENT &&
        res.status_code != rfc::STATUS_PARTIAL_CONTENT;
    let hdrs_ok = !res.has_header("content-length") &&
        !res.has_header("content-type") &&
        !res.has_header("transfer-encoding");
    guard realtime_internal::is_valid_webtransport_session_id(session.session_id) && status_ok && hdrs_ok else {
        session.is_active = false;
        return false;
    }
    session.is_active = true;
    session.is_draining = false;
    session.close_code = 0;
    session.close_reason.clear();
    return true;
}

// ---- Stream Framing (draft-16 Section 4.1 & Section 4.2) -----------------

// Encodes a WebTransport unidirectional stream header:
// Stream Type (0x54) || Session ID (varint)
fn encode_webtransport_uni_stream_header<B>(
    session_id: u64,
    out:        B&,
) {
    guard realtime_internal::is_valid_webtransport_session_id(session_id) else { return; }
    realtime_internal::write_varint(out, rfc::STREAM_TYPE_WEBTRANSPORT);
    realtime_internal::write_varint(out, session_id);
}

// Decodes a WebTransport unidirectional stream header from wire bytes.
//
// Example:
//   wire = [0x40, 0x54, 0x04]
//   returns: WebTransportUniStreamHeader { session_id: 4, header_len: 3 }, ok = true
fn decode_webtransport_uni_stream_header(
    wire: const u8[:],
) -> WebTransportUniStreamHeader, bool {
    var idx: i64 = 0;
    let stype, ok1 = realtime_internal::read_varint(wire, idx);
    guard ok1 && stype == rfc::STREAM_TYPE_WEBTRANSPORT else {
        return WebTransportUniStreamHeader { .. }, false;
    }

    let sid, ok2 = realtime_internal::read_varint(wire, idx);
    guard ok2 && realtime_internal::is_valid_webtransport_session_id(sid) else {
        return WebTransportUniStreamHeader { .. }, false;
    }

    return WebTransportUniStreamHeader { session_id: sid, header_len: idx }, true;
}

// Encodes a WebTransport bidirectional stream opening header:
// Signal Value (0x41) || Session ID (varint)
fn encode_webtransport_bidi_stream_header<B>(
    session_id: u64,
    out:        B&,
) {
    guard realtime_internal::is_valid_webtransport_session_id(session_id) else { return; }
    realtime_internal::write_varint(out, rfc::WEBTRANSPORT_BIDI_SIGNAL);
    realtime_internal::write_varint(out, session_id);
}

// Decodes a WebTransport bidirectional stream opening header from wire bytes.
//
// Example:
//   wire = [0x40, 0x41, 0x04]
//   returns: WebTransportBidiStreamHeader { session_id: 4, header_len: 3 }, ok = true
fn decode_webtransport_bidi_stream_header(
    wire: const u8[:],
) -> WebTransportBidiStreamHeader, bool {
    var idx: i64 = 0;
    let signal, ok1 = realtime_internal::read_varint(wire, idx);
    guard ok1 && signal == rfc::WEBTRANSPORT_BIDI_SIGNAL else {
        return WebTransportBidiStreamHeader { .. }, false;
    }

    let sid, ok2 = realtime_internal::read_varint(wire, idx);
    guard ok2 && realtime_internal::is_valid_webtransport_session_id(sid) else {
        return WebTransportBidiStreamHeader { .. }, false;
    }

    return WebTransportBidiStreamHeader { session_id: sid, header_len: idx }, true;
}

// ---- Datagram Framing (draft-16 Section 5 & RFC 9221) ---------------------

// Encodes a WebTransport datagram (RFC 9297 / draft-ietf-webtrans-http3 §5):
// Quarter Stream ID (varint = session_id / 4) || Context ID (varint = 0) || Datagram Payload
fn encode_webtransport_datagram<B>(
    session_id: u64,
    payload:    const u8[:],
    out:        B&,
) {
    guard realtime_internal::is_valid_webtransport_session_id(session_id) else { return; }
    realtime_internal::write_varint(out, session_id >> 2);
    realtime_internal::write_varint(out, 0);
    out.append(payload);
}

// Decodes a WebTransport datagram from wire bytes (RFC 9297 / draft-ietf-webtrans-http3 §5).
//
// Example:
//   wire = [0x01, 0x00, 'p', 'i', 'n', 'g']
//   returns: true, out.session_id = 4, out.payload = "ping"
fn decode_webtransport_datagram(
    wire: const u8[:],
    out:  WebTransportDatagram&,
) -> bool {
    var idx: i64 = 0;
    let quarter_id, ok1 = realtime_internal::read_varint(wire, idx);
    guard ok1 && quarter_id <= 0x0FFFFFFFFFFFFFFF else { return false; }
    let ctx_id, ok2 = realtime_internal::read_varint(wire, idx);
    guard ok2 && ctx_id == 0 else { return false; }
    guard idx >= 0 && idx <= wire.len else { return false; }
    guard out.payload.try_set(wire[idx..]) else { return false; }

    out.session_id = goose_core::mul_sat_u64(quarter_id, 4);
    return true;
}

const MAX_WEBTRANSPORT_DATAGRAM_BYTES: i64 = 1200;

// Decodes and enforces active session state, datagram enablement, session match, and datagram
// byte quota for an inbound WebTransport datagram.
fn accept_webtransport_datagram(
    session:         const WebTransportSession&,
    wire:            const u8[:],
    out:             WebTransportDatagram&,
    max_dgram_bytes: i64 = MAX_WEBTRANSPORT_DATAGRAM_BYTES,
) -> bool {
    guard session.is_active && !session.is_draining && session.datagrams_enabled else { return false; }
    guard decode_webtransport_datagram(wire, out) else { return false; }
    guard out.session_id == session.session_id && out.payload.len <= max_dgram_bytes else {
        out = WebTransportDatagram { .. };
        return false;
    }
    return true;
}

// Decodes an inbound WebTransport datagram and validates active session state and quota in `demuxer`.
fn route_webtransport_datagram(
    demuxer:         const WebTransportDemuxer&,
    wire:            const u8[:],
    out:             WebTransportDatagram&,
    max_dgram_bytes: i64 = MAX_WEBTRANSPORT_DATAGRAM_BYTES,
) -> bool {
    guard decode_webtransport_datagram(wire, out) else { return false; }
    let st, found = get_webtransport_session_state(demuxer, out.session_id);
    guard found && st == WebTransportSessionState.Active && out.payload.len <= max_dgram_bytes else {
        out = WebTransportDatagram { .. };
        return false;
    }
    return true;
}

// Encodes an RFC 9221 QUIC DATAGRAM frame (Type 0x31 with varint length).
fn encode_quic_datagram_frame<B>(
    datagram_payload: const u8[:],
    out:              B&,
) {
    realtime_internal::write_varint(out, rfc::QUIC_FRAME_DATAGRAM_LEN);
    realtime_internal::write_varint(out, datagram_payload.len as u64);
    out.append(datagram_payload);
}

// Decodes an RFC 9221 QUIC DATAGRAM frame.
//
// Example:
//   wire = [0x31, 0x04, 't', 'e', 's', 't']
//   returns: true, out_payload = "test"
// Defense(quic-dgram-cap): Checks payload length against ws_buf_cap(out_payload) before
// clear/append; removing truncates or panics on oversized RFC 9221 datagrams.
fn decode_quic_datagram_frame<B>(
    wire:        const u8[:],
    out_payload: B&,
) -> bool {
    var idx: i64 = 0;
    let frame_type, ok_t = realtime_internal::read_varint(wire, idx);
    guard ok_t else { return false; }

    guard frame_type == rfc::QUIC_FRAME_DATAGRAM || frame_type == rfc::QUIC_FRAME_DATAGRAM_LEN else {
        return false;
    }

    var payload_end = wire.len;
    if frame_type == rfc::QUIC_FRAME_DATAGRAM_LEN {
        let len, ok_l = realtime_internal::read_varint(wire, idx);
        guard ok_l && idx >= 0 && idx <= wire.len else { return false; }
        let rem_len = goose_core::sub_sat_i64(wire.len, idx) as u64;
        guard len == rem_len && len <= 0x7FFFFFFFFFFFFFFF else {
            return false;
        }
        payload_end = goose_core::add_sat_i64(idx, len as i64);
    }

    let p_start = idx;
    let p_end = payload_end;
    guard p_start >= 0 && p_start <= p_end && p_end <= wire.len else { return false; }
    guard goose_core::sub_sat_i64(p_end, p_start) <= realtime_internal::ws_buf_cap(out_payload) else {
        return false;
    }
    out_payload.clear();
    out_payload.append(wire[p_start..p_end]);
    return true;
}

// ---- HTTP/3 Error Code Mapping (draft-16 Section 4.3) ---------------------

// Maps a 32-bit WebTransport application error code to HTTP/3 error code space,
// skipping HTTP/3 GREASE code points (0x1f * N + 0x21).
fn webtransport_code_to_http_code(app_err: u32) -> u64 {
    let n = app_err as u64;
    return rfc::WEBTRANSPORT_ERROR_FIRST + n + (n / 0x1E);
}

// Translates an HTTP/3 error code back to a 32-bit WebTransport application error code.
fn http_code_to_webtransport_code(h3_err: u64) -> u32, bool {
    guard h3_err >= rfc::WEBTRANSPORT_ERROR_FIRST && h3_err <= rfc::WEBTRANSPORT_ERROR_LAST else {
        return 0, false;
    }
    if h3_err >= 0x21 && ((h3_err - 0x21) % 0x1F) == 0 {
        return 0, false;
    }
    let shifted = h3_err - rfc::WEBTRANSPORT_ERROR_FIRST;
    let app_err = shifted - (shifted / 0x1F);
    return app_err as u32, true;
}

// ---- WebTransport Capsule Codecs (draft-16 Section 8 & RFC 9297) ----------

const MAX_WEBTRANSPORT_CAPSULE_LEN: u64 = 65536;

// Recognized HTTP Capsule types decoded by `decode_webtransport_capsule` (draft-16 Section 8 and
// RFC 9297). Defaults to `Unknown` in `WebTransportCapsule`.
enum WebTransportCapsuleKind {
    // `CAPSULE_CLOSE_WEBTRANSPORT` (0x2843): carries `error_code` and UTF-8 `reason`.
    CloseSession,
    // `CAPSULE_DRAIN_WEBTRANSPORT`: graceful session drain signal with empty body.
    DrainSession,
    // `CAPSULE_WT_RESET_STREAM`: carries `stream_id` and `error_code`.
    ResetStream,
    // `CAPSULE_WT_STOP_SENDING`: carries `stream_id` and `error_code`.
    StopSending,
    // `CAPSULE_DATAGRAM`: HTTP datagram capsule; raw bytes remain in `WebTransportCapsule.payload`.
    Datagram,
    // Any other valid capsule type varint (ignored by session handlers; payload still bounded).
    Unknown,
}

// Parse outcome returned by `decode_webtransport_capsule`.
// On `NeedMoreBytes` or `Invalid`, the caller's cursor `idx` is left unchanged.
enum WebTransportCapsuleStatus {
    // Complete capsule decoded into `out` and `idx` advanced past the capsule bytes.
    Ok,
    // Fewer bytes remained than needed for type varint, length varint, or declared payload.
    NeedMoreBytes,
    // Capsule exceeded `MAX_WEBTRANSPORT_CAPSULE_LEN` or its body failed capsule-specific decoding.
    Invalid,
}

struct WebTransportCapsule {
    kind:         WebTransportCapsuleKind = WebTransportCapsuleKind.Unknown,
    capsule_type: u64                     = 0,
    error_code:   u32                     = 0,
    stream_id:    u64                     = 0,
    reason:       u8[..1024]              = [],
    payload:      const u8[:]             = "",
}

// Encodes an HTTP Capsule (`Type (varint) || Length (varint) || Payload`) per RFC 9297 §3.2.
// Rolls back `out` on insufficient buffer capacity.
fn encode_webtransport_capsule<B>(
    capsule_type: u64,
    payload:      const u8[:],
    out:          B&,
) -> bool {
    guard capsule_type <= rfc::QUIC_VARINT_MAX else { return false; }
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };

    var hdr: u8[..16] = [];
    realtime_internal::write_varint(hdr, capsule_type);
    realtime_internal::write_varint(hdr, payload.len as u64);
    guard hdr.len > 0 && out.try_append(hdr[..]) && out.try_append(payload) else {
        return false;
    }
    committed = true;
    return true;
}

// Encodes a CLOSE_WEBTRANSPORT_SESSION capsule:
// Capsule Type (varint 0x2843) || Length (varint: 4 + reason.len) || Error Code (4B BE) || Reason
fn encode_webtransport_close_session<B>(
    error_code: u32,
    reason:     const u8[:],
    out:        B&,
) {
    let r_len = reason.len;
    var eff_len = min(r_len, 1024);
    if r_len > 1024 {
        while eff_len > 0 && eff_len < r_len && (reason[eff_len] & 0xC0) == 0x80 {
            eff_len -= 1;
        }
    }
    let eff_reason = if eff_len > 0 && eff_len <= r_len && reason[..eff_len].validate_utf8() {
        reason[..eff_len]
    } else {
        ""
    };

    var body: u8[..1032] = [];
    body.append_u32_be(error_code);
    guard body.try_append(eff_reason) else { return; }
    let _ = encode_webtransport_capsule(rfc::CAPSULE_CLOSE_WEBTRANSPORT, body[..], out);
}

// Decodes a CLOSE_WEBTRANSPORT_SESSION capsule from its payload.
//
// Example:
//   payload = [0x00, 0x00, 0x00, 0x00, 'b', 'y', 'e']
//   returns: true, out.error_code = 0, out.reason = "bye"
// Defense(wt-close-be-u32): Uses core::read_be_u32 after payload.len >= 4 check instead of
// mixed-width manual shifts.
fn decode_webtransport_close_session(
    payload: const u8[:],
    out:     WebTransportCloseSession&,
) -> bool {
    guard payload.len >= 4 else { return false; }
    let reason = payload[4..];
    guard reason.validate_utf8() && out.reason.try_set(reason) else { return false; }

    let code = goose_core::read_be_u32(payload, 0);
    out.error_code = code;
    return true;
}

// Encodes a DRAIN_WEBTRANSPORT_SESSION capsule:
// Capsule Type (varint 0x78AE) || Length (varint 0)
fn encode_webtransport_drain_session<B>(out: B&) {
    let _ = encode_webtransport_capsule(rfc::CAPSULE_DRAIN_WEBTRANSPORT, "", out);
}

// Validates a DRAIN_WEBTRANSPORT_SESSION capsule payload (length must be 0).
//
// Example:
//   payload = []
//   returns: true
fn decode_webtransport_drain_session(payload: const u8[:]) -> bool {
    return payload.len == 0;
}

// Encodes a WT_RESET_STREAM capsule (draft-ietf-webtrans-http3-16 / draft-ietf-webtrans-http2):
// Capsule Type (varint 0x190B4D39) || Length (varint) || Stream ID (varint) || Error Code (varint)
fn encode_webtransport_reset_stream<B>(
    stream_id:  u64,
    error_code: u32,
    out:        B&,
) {
    var tmp_body: u8[..32] = [];
    realtime_internal::write_varint(tmp_body, stream_id);
    realtime_internal::write_varint(tmp_body, error_code as u64);
    let _ = encode_webtransport_capsule(rfc::CAPSULE_WT_RESET_STREAM, tmp_body[..], out);
}

// Decodes a WT_RESET_STREAM capsule from its payload.
//
// Example:
//   payload = [0x01, 0x00]
//   returns: WebTransportStreamReset { stream_id: 1, error_code: 0 }, ok = true
fn decode_webtransport_reset_stream(
    payload: const u8[:],
) -> WebTransportStreamReset, bool {
    var idx: i64 = 0;
    let sid, ok1 = realtime_internal::read_varint(payload, idx);
    guard ok1 else { return WebTransportStreamReset { .. }, false; }

    let code, ok2 = realtime_internal::read_varint(payload, idx);
    guard ok2 && idx == payload.len && code <= 0xFFFFFFFF else {
        return WebTransportStreamReset { .. }, false;
    }

    return WebTransportStreamReset { stream_id: sid, error_code: code as u32 }, true;
}

// Encodes a WT_STOP_SENDING capsule (draft-ietf-webtrans-http3-16 / draft-ietf-webtrans-http2):
// Capsule Type (varint 0x190B4D3A) || Length (varint) || Stream ID (varint) || Error Code (varint)
fn encode_webtransport_stop_sending<B>(
    stream_id:  u64,
    error_code: u32,
    out:        B&,
) {
    var tmp_body: u8[..32] = [];
    realtime_internal::write_varint(tmp_body, stream_id);
    realtime_internal::write_varint(tmp_body, error_code as u64);
    let _ = encode_webtransport_capsule(rfc::CAPSULE_WT_STOP_SENDING, tmp_body[..], out);
}

// Decodes a WT_STOP_SENDING capsule from its payload.
//
// Example:
//   payload = [0x01, 0x00]
//   returns: WebTransportStreamStopSending { stream_id: 1, error_code: 0 }, ok = true
fn decode_webtransport_stop_sending(
    payload: const u8[:],
) -> WebTransportStreamStopSending, bool {
    var idx: i64 = 0;
    let sid, ok1 = realtime_internal::read_varint(payload, idx);
    guard ok1 else { return WebTransportStreamStopSending { .. }, false; }

    let code, ok2 = realtime_internal::read_varint(payload, idx);
    guard ok2 && idx == payload.len && code <= 0xFFFFFFFF else {
        return WebTransportStreamStopSending { .. }, false;
    }

    return WebTransportStreamStopSending { stream_id: sid, error_code: code as u32 }, true;
}

// Decodes a known WebTransport capsule payload according to `ctype`.
//
// Example:
//   ctype = 0x78AE, body = [] -> returns Ok, out.kind = DrainSession
fn decode_known_webtransport_capsule(
    ctype: u64,
    body:  const u8[:],
    out:   WebTransportCapsule&,
) -> WebTransportCapsuleStatus {
    if ctype == rfc::CAPSULE_CLOSE_WEBTRANSPORT {
        var cs = WebTransportCloseSession { .. };
        guard decode_webtransport_close_session(body, cs) else {
            return WebTransportCapsuleStatus.Invalid;
        }
        out.kind = WebTransportCapsuleKind.CloseSession;
        out.error_code = cs.error_code;
        let _ = out.reason.try_set(cs.reason[..]);
        return WebTransportCapsuleStatus.Ok;
    }
    if ctype == rfc::CAPSULE_DRAIN_WEBTRANSPORT {
        guard decode_webtransport_drain_session(body) else {
            return WebTransportCapsuleStatus.Invalid;
        }
        out.kind = WebTransportCapsuleKind.DrainSession;
        return WebTransportCapsuleStatus.Ok;
    }
    if ctype == rfc::CAPSULE_WT_RESET_STREAM {
        let rs, ok_rs = decode_webtransport_reset_stream(body);
        guard ok_rs else { return WebTransportCapsuleStatus.Invalid; }
        out.kind = WebTransportCapsuleKind.ResetStream;
        out.stream_id = rs.stream_id;
        out.error_code = rs.error_code;
        return WebTransportCapsuleStatus.Ok;
    }
    if ctype == rfc::CAPSULE_WT_STOP_SENDING {
        let ss, ok_ss = decode_webtransport_stop_sending(body);
        guard ok_ss else { return WebTransportCapsuleStatus.Invalid; }
        out.kind = WebTransportCapsuleKind.StopSending;
        out.stream_id = ss.stream_id;
        out.error_code = ss.error_code;
        return WebTransportCapsuleStatus.Ok;
    }
    out.kind = if ctype == rfc::CAPSULE_DATAGRAM {
        WebTransportCapsuleKind.Datagram
    } else {
        WebTransportCapsuleKind.Unknown
    };
    return WebTransportCapsuleStatus.Ok;
}

// Decodes one RFC 9297 / draft-16 WebTransport capsule from `wire` starting at `idx`.
// Advances `idx` on `Ok`; leaves `idx` unchanged on `NeedMoreBytes` or `Invalid`.
//
// Example:
//   wire = [0x78, 0xAE, 0x00] (DRAIN_WEBTRANSPORT_SESSION), idx = 0
//   returns: Ok, out.kind = DrainSession, idx = 3
fn decode_webtransport_capsule(
    wire: const u8[:],
    idx:  i64&,
    out:  WebTransportCapsule&,
) -> WebTransportCapsuleStatus {
    out = WebTransportCapsule { .. };
    var cur = idx;
    let ctype, ok_t = realtime_internal::read_varint(wire, cur);
    guard ok_t else { return WebTransportCapsuleStatus.NeedMoreBytes; }

    let clen, ok_l = realtime_internal::read_varint(wire, cur);
    guard ok_l else { return WebTransportCapsuleStatus.NeedMoreBytes; }
    guard clen <= MAX_WEBTRANSPORT_CAPSULE_LEN else { return WebTransportCapsuleStatus.Invalid; }

    let clen_i = clen as i64;
    let body_end = cur + clen_i;
    guard cur >= 0 && clen_i >= 0 && body_end >= cur && body_end <= wire.len else {
        return WebTransportCapsuleStatus.NeedMoreBytes;
    }
    let body = wire[cur..body_end];
    out.capsule_type = ctype;
    out.payload = body;
    let st = decode_known_webtransport_capsule(ctype, body, out);
    guard st == WebTransportCapsuleStatus.Ok else {
        out = WebTransportCapsule { .. };
        return st;
    }
    idx = body_end;
    return WebTransportCapsuleStatus.Ok;
}

// Applies a decoded WebTransport session capsule to `session`.
fn apply_webtransport_capsule(session: WebTransportSession&, cap: const WebTransportCapsule&) {
    if cap.kind == WebTransportCapsuleKind.CloseSession {
        close_webtransport_session(session, cap.error_code, cap.reason[..]);
    } else if cap.kind == WebTransportCapsuleKind.DrainSession {
        drain_webtransport_session(session);
    }
}

// Consumes and applies all complete capsules buffered on a WebTransport CONNECT stream in `rx_buf`.
// Returns `false` if a malformed capsule is encountered.
fn process_webtransport_connect_capsules(
    session: WebTransportSession&,
    rx_buf:  u8[>..]&,
) -> bool {
    let rx_n = rx_buf.len;
    var cursor: i64 = 0;
    var cap = WebTransportCapsule { .. };
    while cursor < rx_n {
        let st = decode_webtransport_capsule(rx_buf[..], cursor, cap);
        if st == WebTransportCapsuleStatus.NeedMoreBytes {
            break;
        }
        if st == WebTransportCapsuleStatus.Invalid {
            rx_buf.compact_wire_buffer(cursor);
            return false;
        }
        apply_webtransport_capsule(session, cap);
    }
    rx_buf.compact_wire_buffer(cursor);
    return true;
}

// Consumes and applies all complete capsules for `session_id` in `demuxer`.
fn process_webtransport_demuxer_capsules(
    demuxer:    WebTransportDemuxer&,
    session_id: u64,
    rx_buf:     u8[>..]&,
) -> bool {
    let rx_n = rx_buf.len;
    var cursor: i64 = 0;
    var cap = WebTransportCapsule { .. };
    while cursor < rx_n {
        let st = decode_webtransport_capsule(rx_buf[..], cursor, cap);
        if st == WebTransportCapsuleStatus.NeedMoreBytes {
            break;
        }
        if st == WebTransportCapsuleStatus.Invalid {
            rx_buf.compact_wire_buffer(cursor);
            return false;
        }
        if cap.kind == WebTransportCapsuleKind.CloseSession {
            let _ = close_webtransport_demuxer_session(demuxer, session_id, cap.error_code, cap.reason[..]);
        } else if cap.kind == WebTransportCapsuleKind.DrainSession {
            let _ = drain_webtransport_demuxer_session(demuxer, session_id);
        }
    }
    rx_buf.compact_wire_buffer(cursor);
    return true;
}

// ---- Session State Management --------------------------------------------

fn close_webtransport_session(session: WebTransportSession&, code: u32, reason: const u8[:]) {
    session.is_active = false;
    session.close_code = code;
    let copy_len = min(reason.len, session.close_reason.cap);
    guard copy_len >= 0 && copy_len <= reason.len else { return; }
    let _ = session.close_reason.try_set(reason[..copy_len]);
}

fn drain_webtransport_session(session: WebTransportSession&) {
    session.is_draining = true;
}

fn is_webtransport_session_open(session: const WebTransportSession&) -> bool {
    return session.is_active && !session.is_draining;
}

// ---- WebTransport Stream Demuxing & Session Routing ---------------------

// Directionality classification of a WebTransport stream routed by `WebTransportDemuxer`.
// Defaults to `Unknown` in `WebTransportStreamPayload` and `WebTransportStreamRoute`.
enum WebTransportStreamKind {
    // Client- or server-initiated bidirectional WebTransport stream (varint value `0x41`,
    // encoded on the wire as `[0x40, 0x41]` via `write_varint`).
    Bidirectional,
    // Unidirectional WebTransport stream (stream type prefix `0x54`).
    Unidirectional,
    // Uninitialized or unrecognized stream kind.
    Unknown,
}

// Lifecycle state for an entry in `WebTransportDemuxer.sessions`. Defaults to `Closed`.
// Note: `Connecting` is defined for symmetry but is never assigned by the current demuxer
// (`register_webtransport_session` transitions directly to `Active`).
enum WebTransportSessionState {
    // Session is closed or slot is unused; eligible for slot reuse when registering a new session.
    Closed,
    // Defined for symmetry/future handshake tracking; not currently emitted by the demuxer.
    Connecting,
    // Session is open and accepts new streams and datagrams.
    Active,
    // Session is draining; no new streams/datagrams should be admitted while in-flight work finishes.
    Draining,
}

struct WebTransportStreamPayload {
    kind:       WebTransportStreamKind = WebTransportStreamKind.Unknown,
    stream_id:  u64                    = 0,
    session_id: u64                    = 0,
    payload:    const u8[:]            = "",
    fin:        bool                   = false,
}

struct WebTransportStreamRoute {
    stream_id:       u64                    = 0,
    session_id:      u64                    = 0,
    kind:            WebTransportStreamKind = WebTransportStreamKind.Unknown,
    is_open:         bool                   = false,
    bytes_delivered: u64                    = 0,
}

struct WebTransportSessionEntry {
    session_id:      u64                      = 0,
    state:           WebTransportSessionState = WebTransportSessionState.Closed,
    close_code:      u32                      = 0,
    close_reason:    u8[..1024]               = [],
    bytes_received:  u64                      = 0,
    frames_received: u64                      = 0,
    streams_count:   u32                      = 0,
}

struct WebTransportDemuxer {
    sessions:         WebTransportSessionEntry[..16] = [],
    streams:          WebTransportStreamRoute[..64]  = [],
    total_dispatched: u64                            = 0,
    dropped_frames:   u64                            = 0,
}

// draft-ietf-webtrans-overview Section 4.2: Bidirectional Streams - WebTransport Bidirectional Stream Header Demux
// draft-ietf-webtrans-http3 Section 4.2: Bidirectional Streams - WebTransport Bidirectional Stream Header Demux
// Demuxes a WebTransport bidirectional stream opening frame.
// Requires 0x41 signal + client-initiated bidirectional Session ID varint (4*N); invalid frames are rejected.
//
// Example:
//   wire = [0x40, 0x41, 0x04, 'd', 'a', 't', 'a']
//   returns: session_id = 4, payload = "data", ok = true
fn demux_webtransport_bidi_stream(
    wire: const u8[:],
) -> u64, const u8[:], bool {
    let hdr, ok = decode_webtransport_bidi_stream_header(wire);
    guard ok else { return 0, wire[..0], false; }
    let h_len = hdr.header_len;
    guard h_len >= 0 && h_len <= wire.len else { return 0, wire[..0], false; }
    return hdr.session_id, wire[h_len..], true;
}

// draft-ietf-webtrans-http3 Section 4.1: Unidirectional Streams - WebTransport Stream Type and Session ID Demux
// Demuxes a WebTransport unidirectional stream opening frame.
// Validates 0x54 (STREAM_TYPE_WEBTRANSPORT) stream type prefix followed by client bidi Session ID varint (4*N).
//
// Example:
//   wire = [0x40, 0x54, 0x04, 'u', 'n', 'i']
//   returns: session_id = 4, payload = "uni", ok = true
fn demux_webtransport_uni_stream(
    wire: const u8[:],
) -> u64, const u8[:], bool {
    let hdr, ok = decode_webtransport_uni_stream_header(wire);
    guard ok else { return 0, wire[..0], false; }
    let h_len = hdr.header_len;
    guard h_len >= 0 && h_len <= wire.len else { return 0, wire[..0], false; }
    return hdr.session_id, wire[h_len..], true;
}

// Registers a new active session into the demuxer, reusing closed session slots if full.
fn register_webtransport_session(demuxer: WebTransportDemuxer&, session_id: u64) -> bool {
    guard realtime_internal::is_valid_webtransport_session_id(session_id) else { return false; }
    let entry = WebTransportSessionEntry {
        session_id: session_id,
        state:      WebTransportSessionState.Active,
        ..
    };
    for &s in demuxer.sessions {
        if s.session_id == session_id {
            s = entry;
            realtime_internal::close_session_streams(demuxer, session_id);
            return true;
        }
    }
    if demuxer.sessions.try_push(entry) {
        realtime_internal::close_session_streams(demuxer, session_id);
        return true;
    }
    for &s in demuxer.sessions {
        if s.state == WebTransportSessionState.Closed {
            let old_sid = s.session_id;
            realtime_internal::close_session_streams(demuxer, old_sid);
            realtime_internal::close_session_streams(demuxer, session_id);
            s = entry;
            return true;
        }
    }
    return false;
}

// Updates session state (Connecting, Active, Draining, Closed).
fn set_webtransport_session_state(
    demuxer:    WebTransportDemuxer&,
    session_id: u64,
    state:      WebTransportSessionState,
) -> bool {
    let s_idx, has_s = realtime_internal::find_session_entry_index(demuxer, session_id);
    guard has_s && s_idx >= 0 && s_idx < demuxer.sessions.len else { return false; }
    demuxer.sessions[s_idx].state = state;
    if state == WebTransportSessionState.Closed {
        realtime_internal::close_session_streams(demuxer, session_id);
    }
    return true;
}

// Queries current session state.
fn get_webtransport_session_state(
    demuxer:    const WebTransportDemuxer&,
    session_id: u64,
) -> WebTransportSessionState, bool {
    let s_idx, has_s = realtime_internal::find_session_entry_index(demuxer, session_id);
    guard has_s && s_idx >= 0 && s_idx < demuxer.sessions.len else {
        return WebTransportSessionState.Closed, false;
    }
    return demuxer.sessions[s_idx].state, true;
}

// Drains an active session (rejects new streams, drains existing).
fn drain_webtransport_demuxer_session(demuxer: WebTransportDemuxer&, session_id: u64) -> bool {
    return set_webtransport_session_state(demuxer, session_id, WebTransportSessionState.Draining);
}

// Closes a session with error code and reason, and closes all associated open stream routes.
fn close_webtransport_demuxer_session(
    demuxer:    WebTransportDemuxer&,
    session_id: u64,
    code:       u32,
    reason:     const u8[:],
) -> bool {
    let s_idx, has_s = realtime_internal::find_session_entry_index(demuxer, session_id);
    guard has_s && s_idx >= 0 && s_idx < demuxer.sessions.len else { return false; }
    let sess .= demuxer.sessions[s_idx];
    sess.state = WebTransportSessionState.Closed;
    sess.close_code = code;
    let copy_len = min(reason.len, sess.close_reason.cap);
    if copy_len >= 0 && copy_len <= reason.len {
        let _ = sess.close_reason.try_set(reason[..copy_len]);
    }
    realtime_internal::close_session_streams(demuxer, session_id);
    return true;
}

// draft-ietf-webtrans-overview Section 4.2: Bidirectional Streams - Demuxes stream wire bytes and dispatches to session
// Zero-heap demuxer for QUIC streams. Handles both stream initiation and continuous streaming chunks.
//
// Example:
//   stream_id = 4, wire = [0x40, 0x41, 0x04, 'p', 'i', 'n', 'g'], fin = true
//   returns: ok = true, out.session_id = 4, out.payload = "ping", out.fin = true
fn demux_webtransport_stream(
    demuxer:   WebTransportDemuxer&,
    stream_id: u64,
    wire:      const u8[:],
    fin:       bool,
    out:       WebTransportStreamPayload&,
) -> bool {
    let route_idx, has_route = realtime_internal::find_stream_route_index(demuxer, stream_id);
    if has_route {
        return realtime_internal::route_existing_stream(demuxer, route_idx, wire, fin, out);
    }

    return realtime_internal::route_new_stream(demuxer, stream_id, wire, fin, out);
}

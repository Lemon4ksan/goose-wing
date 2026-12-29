// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === Live WebSocket Transport (WsConn over TCP / TLS 1.3) ===
//
// Module map:
//   HTTP head -> read_http1_head / parse_http1_status_code / find_http1_header_counted
//   transport -> send_all_transport / send_all_conn_transport
//   upgrade   -> validate_ws_upgrade_headers
//
// Usage:
//   let code, ok = realtime::parse_http1_status_code(head);
//   let sent = realtime::send_all_conn_transport(conn, wire);

// Live RFC 6455 WebSocket transport (`WsConn`) over TCP or TLS 1.3 `net::Transport`.
namespace wing_realtime;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import os;
import core;
import rfc.ws;
import security.cors;
import net.transport;
import .internal;
import .ws_deflate;
import .ws_handshake;
import .ws_pmd_internal;
import .websocket;

namespace core = wing_core;
namespace net = wing_net;
namespace realtime_internal = wing_realtime_internal;
namespace rfc = wing_rfc;
namespace security = wing_security;

const WS_LIVE_MAX_RX_WIRE_BYTES:  i64 = 131072;
const WS_LIVE_MAX_CTRL_FRAMES:    u64 = 16;
const WS_LIVE_MAX_FRAG_FRAMES:    u64 = 16384;
const WS_LIVE_HEAD_MAX_BYTES:     i64 = 8192;
const WS_LIVE_CLOSE_DRAIN_MS:     u32 = 250;
const WS_LIVE_MAX_PMD_RATIO:      i64 = 200;
const WS_LIVE_MIN_PMD_CAP:        i64 = 1048576;
const WS_LIVE_UNLIMITED_PMD_CAP:  i64 = 16777216;
const WS_LIVE_CLOSE_DRAIN_FRAMES: i64 = 64;

// Live RFC 6455 WebSocket connection owning a `net::Transport` (TCP or TLS 1.3) and frame state.
struct WsConn {
    tr:                     net::Transport   = net::Transport.Disconnected,
    ws:                     WebSocketSession = new_websocket_session(true),
    negotiated_subprotocol: u8[..64]         = [],
    open:                   bool             = false,
    tx_frag_is_text:        bool             = false,
    tx_utf8_state:          u8               = 0,
    rx_history:             u8[..32768]      = [],
    tx_history:             u8[..32768]      = [],
    rx_buf:                 u8[>..]          = [],
}

// Writes all bytes of `data` to `t`, looping on partial writes until completion or transport error.
fn send_all_transport(t: net::Transport, data: const u8[:]) -> bool {
    let n_total = data.len;
    var off: i64 = 0;
    while off < n_total {
        let n = t.send(data[off..]);
        guard n > 0 && n <= n_total - off else { return false; }
        off += n;
    }
    return true;
}

// Writes a full WebSocket frame to `conn.tr`, invalidating `conn` if a partial frame write fails mid-frame.
fn send_all_conn_transport(conn: WsConn&, data: const u8[:]) -> bool {
    let n_total = data.len;
    var off: i64 = 0;
    while off < n_total {
        let n = conn.tr.send(data[off..]);
        if n <= 0 || n > n_total - off {
            if off > 0 {
                if net::is_connected(conn.tr) { conn.tr.close(); }
                conn.tr = net::Transport.Disconnected;
                conn.open = false;
                conn.ws.is_closed = true;
            }
            return false;
        }
        off += n;
    }
    return true;
}

// Reads HTTP/1.1 headers up to `\r\n\r\n` into `out_head`, saving trailing bytes in `out_leftover`.
//
// Example:
//   wire = "HTTP/1.1 101 Switching Protocols\r\n...\r\n\r\n<frame>"
//   returns: true, out_head = "HTTP/1.1 101 ...", out_leftover = "<frame>"
fn read_http1_head(
    t:            net::Transport,
    out_head:     u8[..8192]&,
    out_leftover: u8[>..]&,
    timeout_ms:   u32,
) -> bool {
    out_head.clear();
    out_leftover.clear();
    var raw: u8[>..]  = [];
    var buf: u8[1024] = [0; 1024];

    while raw.len < WS_LIVE_HEAD_MAX_BYTES {
        let n = t.recv_slice(buf[..], timeout_ms);
        guard n > 0 && n <= buf.len else { return false; }
        raw.append(buf[..n]);
        let end_idx = goose_core::fast_find_crlfcrlf(raw[..]);
        if end_idx >= 0 && end_idx <= raw.len - 4 {
            guard out_head.try_set(raw[..end_idx]) else { return false; }
            let trail_off = end_idx + 4;
            if trail_off < raw.len {
                out_leftover.append(raw[trail_off..]);
            }
            return true;
        }
    }
    return false;
}

// Defense(ws-status-version): Defaults to HTTP/1.1 only so malformed or HTTP/1.0 status lines
// cannot complete a WebSocket upgrade (RFC 6455 §4.1, RFC 9112 §2.3); SSE callers opt in via
// `allow_http10 = true` while malformed status lines remain rejected.
// Parses the 3-digit HTTP/1.x status code from a raw response header block.
//
// Example:
//   head = "HTTP/1.1 101 Switching Protocols\r\n..." -> returns (101, true)
fn parse_http1_status_code(head: const u8[:], allow_http10: bool = false) -> i32, bool {
    let first_line, _, has_nl = head.split_once("\r\n");
    let line = if has_nl { first_line } else { head };
    let after_11, ok_11 = line.strip_prefix("HTTP/1.1 ");
    var after_ver = after_11;
    var ok_ver = ok_11;
    if !ok_11 && allow_http10 {
        after_ver, ok_ver = line.strip_prefix("HTTP/1.0 ");
    }
    guard ok_ver && after_ver.len >= 3 && (after_ver.len == 3 || after_ver[3] == ' ') else {
        return 0, false;
    }
    let code_val, ok_c = after_ver[0..3].parse_i32_dec();
    return code_val, ok_c && code_val >= 100 && code_val <= 599;
}

// Scans raw CRLF-separated HTTP/1.1 headers for `name` (case-insensitive) and returns the first
// trimmed value together with total occurrence count (RFC 9110 Section 5.3).
//
// Example:
//   head = "HTTP/1.1 101...\r\nSec-WebSocket-Accept: abc=\r\n", name = "Sec-WebSocket-Accept"
//   returns: ("abc=", 1)
fn find_http1_header_counted(head: const u8[:], name: const u8[:]) -> const u8[:], i64 {
    let head_len = head.len;
    var pos: i64 = 0;
    let first_nl = goose_core::find_crlf(head);
    if first_nl >= 0 && first_nl <= head_len - 2 {
        pos = first_nl + 2;
    }

    var first_val = head[..0];
    var count: i64 = 0;
    while pos < head_len {
        guard pos >= 0 && pos < head.len else { break; }
        let rel = goose_core::find_crlf(head[pos..]);
        let end = if rel >= 0 && rel <= head_len - pos { pos + rel } else { head_len };
        guard pos <= end && end <= head.len else { break; }
        let line = head[pos..end];
        let k, v, ok_col = line.split_once_byte(':');
        if ok_col && k.eq_ascii_fold(name) {
            if count == 0 { first_val = v.trim_lws(); }
            count += 1;
        }
        if rel < 0 || end > head_len - 2 { break; }
        pos = end + 2;
    }
    return first_val, count;
}

fn header_value_contains_token(val: const u8[:], token: const u8[:]) -> bool {
    var tok = goose_core::make_byte_tokenizer(val, ',');
    loop {
        let part, has_part = goose_core::token_next(tok);
        if !has_part { return false; }
        if part.trim_lws().eq_ascii_fold(token) { return true; }
    }
    return false;
}

// Checks whether a comma-separated HTTP/1.1 header contains `token` (case-insensitive).
//
// Example:
//   head = "...\r\nConnection: keep-alive, Upgrade\r\n", name = "Connection", token = "upgrade" -> true
fn http1_head_has_token(head: const u8[:], name: const u8[:], token: const u8[:]) -> bool {
    let head_len = head.len;
    var pos: i64 = 0;
    let first_nl = goose_core::find_crlf(head);
    if first_nl >= 0 && first_nl <= head_len - 2 {
        pos = first_nl + 2;
    }

    while pos < head_len {
        guard pos >= 0 && pos < head.len else { break; }
        let rel = goose_core::find_crlf(head[pos..]);
        let end = if rel >= 0 && rel <= head_len - pos { pos + rel } else { head_len };
        guard pos <= end && end <= head.len else { break; }
        let k, v, ok_col = head[pos..end].split_once_byte(':');
        if ok_col && k.eq_ascii_fold(name) && header_value_contains_token(v, token) {
            return true;
        }
        if rel < 0 || end > head_len - 2 { break; }
        pos = end + 2;
    }
    return false;
}

fn ws_reset_conn(conn: WsConn&) {
    if conn.open || net::is_connected(conn.tr) {
        conn.tr.close();
    }
    conn.tr = net::Transport.Disconnected;
    conn.ws = new_websocket_session(true);
    conn.negotiated_subprotocol.clear();
    conn.open = false;
    conn.tx_frag_is_text = false;
    conn.tx_utf8_state = 0;
    conn.rx_history.clear();
    conn.tx_history.clear();
    conn.rx_buf.clear();
}

// Formats an RFC 7692 `permessage-deflate` client offer for `Sec-WebSocket-Extensions`.
fn ws_format_pmd_offer<B>(cfg: const PerMessageDeflateConfig&, out: B&) -> bool {
    guard out.try_append(rfc::WS_PMD_EXTENSION_NAME) &&
        out.try_append("; client_max_window_bits") else {
        return false;
    }
    if cfg.client_max_window_bits >= rfc::WS_PMD_MIN_WINDOW_BITS &&
       cfg.client_max_window_bits < rfc::WS_PMD_MAX_WINDOW_BITS {
        var bits_buf: u8[..8] = [];
        format(bits_buf, cfg.client_max_window_bits as u64);
        guard out.try_push('=') && out.try_append(bits_buf[..]) else { return false; }
    }
    if cfg.server_no_context_takeover {
        guard out.try_append("; server_no_context_takeover") else { return false; }
    }
    if cfg.client_no_context_takeover {
        guard out.try_append("; client_no_context_takeover") else { return false; }
    }
    if cfg.server_max_window_bits >= rfc::WS_PMD_MIN_WINDOW_BITS &&
       cfg.server_max_window_bits < rfc::WS_PMD_MAX_WINDOW_BITS {
        var s_buf: u8[..8] = [];
        format(s_buf, cfg.server_max_window_bits as u64);
        guard out.try_append("; server_max_window_bits=") && out.try_append(s_buf[..]) else { return false; }
    }
    return true;
}

fn apply_live_pmd_config(ws: WebSocketSession&, cfg: const PerMessageDeflateConfig&) {
    let opts = WsContextTakeoverOptions {
        server_no_context: cfg.server_no_context_takeover,
        client_no_context: cfg.client_no_context_takeover,
    };
    ws.enable_permessage_deflate(WS_COMPRESS_DEDICATED, opts);
    ws.server_max_window_bits = cfg.server_max_window_bits;
    ws.client_max_window_bits = cfg.client_max_window_bits;
}

// Applies RFC 7692 server response `Sec-WebSocket-Extensions` negotiation to a client `WsConn`.
fn ws_negotiate_client_pmd(
    conn:               WsConn&,
    head:               const u8[:],
    offered_extensions: const u8[:],
    cfg:                PerMessageDeflateConfig = PerMessageDeflateConfig { .. },
) -> bool {
    let ext_val, ext_cnt = find_http1_header_counted(head, "Sec-WebSocket-Extensions");
    if ext_cnt == 0 {
        conn.ws.permessage_deflate = false;
        return true;
    }
    guard ext_cnt == 1 && offered_extensions.len > 0 else { return false; }
    let neg, ok_neg = realtime_internal::validate_pmd_server_response(ext_val, offered_extensions, cfg);
    guard ok_neg else { return false; }
    apply_live_pmd_config(conn.ws, neg);
    return true;
}

fn is_valid_ws_upgrade_req_line(req_head: const u8[:]) -> bool {
    let first_line, _, has_nl = req_head.split_once("\r\n");
    guard has_nl else { return false; }
    let rest, is_get = first_line.strip_prefix("GET ");
    guard is_get else { return false; }
    let target, proto, ok_sp = rest.split_once_byte(' ');
    return ok_sp && target.len > 0 && target[0] == '/' && proto == "HTTP/1.1";
}

fn validate_ws_upgrade_headers(req_head: const u8[:], allowed_origin: const u8[:] = "") -> const u8[:], bool {
    guard is_valid_ws_upgrade_req_line(req_head) else { return "", false; }
    let host_val, host_cnt = find_http1_header_counted(req_head, "Host");
    let ver, ver_cnt = find_http1_header_counted(req_head, "Sec-WebSocket-Version");
    let key, key_cnt = find_http1_header_counted(req_head, "Sec-WebSocket-Key");
    let orig_val, orig_cnt = find_http1_header_counted(req_head, "Origin");
    guard orig_cnt <= 1 else { return "", false; }
    if allowed_origin.len > 0 {
        guard orig_cnt == 1 && security::match_cors_origin_pattern(orig_val, allowed_origin) else {
            return "", false;
        }
    }
    guard host_cnt == 1 && host_val.len > 0 && ver_cnt == 1 && ver == "13" else { return "", false; }
    guard http1_head_has_token(req_head, "Upgrade", "websocket") &&
        http1_head_has_token(req_head, "Connection", "upgrade") else {
        return "", false;
    }
    guard key_cnt == 1 && is_valid_websocket_key(key) else { return "", false; }
    return key, true;
}

// Scans all `Sec-WebSocket-Protocol` lines in `head` for exact RFC 6455 Section 4.1 subprotocol token.
fn http1_head_has_subprotocol(head: const u8[:], subprotocol: const u8[:]) -> bool {
    let head_len = head.len;
    var pos: i64 = 0;
    let first_nl = goose_core::find_crlf(head);
    if first_nl >= 0 && first_nl <= head_len - 2 {
        pos = first_nl + 2;
    }
    while pos < head_len {
        guard pos >= 0 && pos < head.len else { break; }
        let rel = goose_core::find_crlf(head[pos..]);
        let end = if rel >= 0 && rel <= head_len - pos { pos + rel } else { head_len };
        guard pos <= end && end <= head.len else { break; }
        let k, v, ok_col = head[pos..end].split_once_byte(':');
        if ok_col && k.eq_ascii_fold("Sec-WebSocket-Protocol") &&
            has_subprotocol_token(v.trim_lws(), subprotocol) {
            return true;
        }
        if rel < 0 || end > head_len - 2 { break; }
        pos = end + 2;
    }
    return false;
}

// Scans all `Sec-WebSocket-Extensions` lines in `head` and negotiates the first valid PMD offer.
fn http1_head_negotiate_pmd(
    head:    const u8[:],
    pmd_cfg: const PerMessageDeflateConfig&,
) -> PerMessageDeflateConfig, bool {
    let head_len = head.len;
    var pos: i64 = 0;
    let first_nl = goose_core::find_crlf(head);
    if first_nl >= 0 && first_nl <= head_len - 2 {
        pos = first_nl + 2;
    }
    while pos < head_len {
        guard pos >= 0 && pos < head.len else { break; }
        let rel = goose_core::find_crlf(head[pos..]);
        let end = if rel >= 0 && rel <= head_len - pos { pos + rel } else { head_len };
        guard pos <= end && end <= head.len else { break; }
        let k, v, ok_col = head[pos..end].split_once_byte(':');
        if ok_col && k.eq_ascii_fold("Sec-WebSocket-Extensions") {
            let parsed_pmd, ok_pmd = negotiate_permessage_deflate(v.trim_lws(), pmd_cfg);
            if ok_pmd { return parsed_pmd, true; }
        }
        if rel < 0 || end > head_len - 2 { break; }
        pos = end + 2;
    }
    return PerMessageDeflateConfig { .. }, false;
}

// Completes a server-side RFC 6455 handshake on a connected TCP or TLS 1.3 `net::Transport`.
// Transfers ownership of `t` into `conn` on `true`; leaves `t` untouched on `false`.
//
// Example:
//   ws_accept_transport(conn, tr, "GET /ws HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\n...", "")
//   returns: true (after writing 101 Switching Protocols)
fn ws_accept_transport(
    conn:           WsConn&,
    t:              net::Transport,
    req_head:       const u8[:],
    leftover:       const u8[:]             = "",
    subprotocol:    const u8[:]             = "",
    allowed_origin: const u8[:]             = "",
    enable_pmd:     bool                    = false,
    pmd_cfg:        PerMessageDeflateConfig = PerMessageDeflateConfig { .. },
) -> bool {
    ws_reset_conn(conn);
    let key, ok_hdrs = validate_ws_upgrade_headers(req_head, allowed_origin);
    guard ok_hdrs else { return false; }

    var accept_key: u8[..64] = [];
    compute_websocket_accept(key, accept_key);
    guard accept_key.len == 28 else { return false; }

    var neg_proto: u8[..64]  = [];
    var resp:      u8[..768] = [];
    guard resp.try_append("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n") &&
        resp.try_append("Connection: Upgrade\r\nSec-WebSocket-Accept: ") &&
        resp.try_append(accept_key[..]) else {
        return false;
    }
    if subprotocol.len > 0 && http1_head_has_subprotocol(req_head, subprotocol) {
        guard neg_proto.try_set(subprotocol) &&
            resp.try_append("\r\nSec-WebSocket-Protocol: ") &&
            resp.try_append(subprotocol) else {
            return false;
        }
    }

    var neg_pmd = PerMessageDeflateConfig { .. };
    var use_pmd = false;
    if enable_pmd {
        let ua, _ = find_http1_header_counted(req_head, "User-Agent");
        if !ws_has_broken_compression(ua) {
            let parsed_pmd, ok_pmd = http1_head_negotiate_pmd(req_head, pmd_cfg);
            if ok_pmd {
                var ext_resp: u8[..192] = [];
                append_permessage_deflate_response(parsed_pmd, ext_resp);
                guard resp.try_append("\r\nSec-WebSocket-Extensions: ") &&
                    resp.try_append(ext_resp[..]) else {
                    return false;
                }
                neg_pmd = parsed_pmd;
                use_pmd = true;
            }
        }
    }

    guard resp.try_append("\r\n\r\n") && send_all_transport(t, resp[..]) else { return false; }

    conn.tr = t;
    conn.ws = new_websocket_session(false);
    if neg_proto.len > 0 {
        let _ = conn.negotiated_subprotocol.try_set(neg_proto[..]);
        let _ = conn.ws.subprotocol.try_set(neg_proto[..]);
    }
    if use_pmd {
        apply_live_pmd_config(conn.ws, neg_pmd);
    }
    if leftover.len > 0 { conn.rx_buf.append(leftover); }
    conn.open = true;
    return true;
}

fn ws_try_send_pmd_frame(conn: WsConn&, opcode: u8, payload: const u8[:]) -> bool, bool {
    guard conn.ws.permessage_deflate && payload.len > 0 else { return false, false; }
    let tx_bits = if conn.ws.is_client { conn.ws.client_max_window_bits } else { conn.ws.server_max_window_bits };
    let tx_win = realtime_internal::pmd_window_bits_to_bytes(tx_bits);
    let reset_tx = ws_should_reset_compressor(conn.ws);
    let dict = if reset_tx { "" } else { conn.tx_history[..] };
    var comp_buf: u8[>..] = [];
    guard core::deflate_sync_flush_with_dict(payload, comp_buf, 6, dict, tx_win) else {
        return false, false;
    }
    let eff_len = realtime_internal::strip_pmd_sync_flush_tail(comp_buf[..]);
    guard eff_len > 0 && eff_len <= comp_buf.len && eff_len < payload.len else {
        return false, false;
    }
    let mask, ok_mask = realtime_internal::ws_next_mask_key(conn.ws);
    guard ok_mask else { return false, true; }
    var wire_out: u8[>..] = [];
    encode_ws_frame_compressed(wire_out, opcode, comp_buf[..eff_len], conn.ws.is_client, mask, true);
    guard wire_out.len > 0 && send_all_conn_transport(conn, wire_out[..]) else {
        return false, true;
    }
    if reset_tx {
        conn.tx_history.clear();
    } else {
        realtime_internal::update_pmd_window_history(conn.tx_history, payload, tx_win);
    }
    return true, true;
}

fn ws_encode_and_send_frame(
    conn:    WsConn&,
    opcode:  u8,
    payload: const u8[:],
    fin:     bool,
) -> bool {
    let mask, ok_mask = realtime_internal::ws_next_mask_key(conn.ws);
    guard ok_mask else { return false; }
    if payload.len <= 4000 {
        var wire_stack: u8[..4096] = [];
        guard realtime_internal::try_encode_ws_frame(
            wire_stack, opcode, payload, conn.ws.is_client, mask, fin,
        ) else {
            return false;
        }
        return send_all_conn_transport(conn, wire_stack[..]);
    }
    var wire_out: u8[>..] = [];
    guard realtime_internal::try_encode_ws_frame(
        wire_out, opcode, payload, conn.ws.is_client, mask, fin,
    ) else {
        return false;
    }
    return send_all_conn_transport(conn, wire_out[..]);
}

fn ws_send_data_frame(conn: WsConn&, opcode: u8, payload: const u8[:]) -> bool {
    guard conn.open && !conn.ws.is_closed && !conn.ws.close_sent &&
        !conn.ws.close_received && !conn.ws.tx_fragmented else {
        return false;
    }
    let pmd_sent, pmd_fatal = ws_try_send_pmd_frame(conn, opcode, payload);
    if pmd_sent { return true; }
    if pmd_fatal { return false; }
    return ws_encode_and_send_frame(conn, opcode, payload, true);
}

// Sends an RFC 6455 UTF-8 text frame over `conn`. Rejects invalid UTF-8 payloads.
fn ws_send_text(conn: WsConn&, text: const u8[:]) -> bool {
    guard text.validate_utf8() else { return false; }
    return ws_send_data_frame(conn, rfc::WS_OPCODE_TEXT, text);
}

// Sends an RFC 6455 binary frame over `conn`.
fn ws_send_binary(conn: WsConn&, data: const u8[:]) -> bool {
    return ws_send_data_frame(conn, rfc::WS_OPCODE_BINARY, data);
}

// Sends an RFC 6455 fragmented data or continuation frame over `conn`.
// Enforces streaming UTF-8 validity across fragmented text frames.
fn ws_send_fragmented(conn: WsConn&, opcode: u8, payload: const u8[:], fin: bool) -> bool {
    guard conn.open && !conn.ws.is_closed && !conn.ws.close_sent && !conn.ws.close_received else {
        return false;
    }
    var next_is_text = conn.tx_frag_is_text;
    var next_utf8_state = conn.tx_utf8_state;
    if conn.ws.tx_fragmented {
        guard opcode == rfc::WS_OPCODE_CONTINUATION else { return false; }
    } else {
        guard opcode == rfc::WS_OPCODE_TEXT || opcode == rfc::WS_OPCODE_BINARY else { return false; }
        next_is_text = opcode == rfc::WS_OPCODE_TEXT;
        next_utf8_state = 0;
    }
    if next_is_text {
        guard goose_core::validate_utf8_dfa_chunk(payload, next_utf8_state, fin) else { return false; }
    }
    guard ws_encode_and_send_frame(conn, opcode, payload, fin) else { return false; }

    conn.ws.tx_fragmented = !fin;
    conn.tx_frag_is_text = if fin { false } else { next_is_text };
    conn.tx_utf8_state = if fin { 0 } else { next_utf8_state };
    return true;
}

// Sends an RFC 6455 continuation fragment over `conn`.
fn ws_send_continuation(conn: WsConn&, payload: const u8[:], fin: bool) -> bool {
    return ws_send_fragmented(conn, rfc::WS_OPCODE_CONTINUATION, payload, fin);
}

// Sends an RFC 6455 Ping control frame over `conn`.
fn ws_send_ping(conn: WsConn&, payload: const u8[:]) -> bool {
    guard conn.open && !conn.ws.is_closed else { return false; }
    var wire_out: u8[..256] = [];
    send_ping(conn.ws, payload, wire_out);
    guard wire_out.len > 0 else { return false; }
    return send_all_conn_transport(conn, wire_out[..]);
}

fn ws_drain_peer_close(conn: WsConn&, drain_timeout_ms: u32) {
    let start_ns = time_ns();
    var reply: u8[..256] = [];
    var chunk: u8[4096]  = [0; 4096];

    for _ in WS_LIVE_CLOSE_DRAIN_FRAMES {
        guard !conn.ws.close_received && !conn.ws.is_closed else { break; }
        if conn.rx_buf.len >= 2 {
            reply.clear();
            var view = WsMessageView { .. };
            let consumed, handled = consume_frame_view(conn.ws, conn.rx_buf[..], view, reply);
            if handled && consumed > 0 {
                if reply.len > 0 { let _ = send_all_transport(conn.tr, reply[..]); }
                conn.rx_buf.compact_wire_buffer(consumed);
                continue;
            }
        }
        let rem_ms, has_budget = calc_remaining_deadline_ms(start_ns, drain_timeout_ms);
        guard has_budget else { break; }
        let n = conn.tr.recv_slice(chunk[..], rem_ms);
        guard n > 0 && n <= chunk.len else { break; }
        guard conn.rx_buf.len <= WS_LIVE_MAX_RX_WIRE_BYTES &&
              n <= WS_LIVE_MAX_RX_WIRE_BYTES - conn.rx_buf.len else { break; }
        conn.rx_buf.append(chunk[..n]);
    }
}

// Sends an RFC 6455 Close frame, drains boundedly for peer Close echo, and closes the transport.
fn ws_close(
    conn:             WsConn&,
    status_code:      u16         = 1000,
    reason:           const u8[:] = "",
    drain_timeout_ms: u32         = WS_LIVE_CLOSE_DRAIN_MS,
) {
    if conn.open && !conn.ws.is_closed {
        var sent_ok = conn.ws.close_sent;
        if !conn.ws.close_sent {
            var wire_out: u8[..256] = [];
            let now_ms = (max(time_ns(), 0) / 1000000) as u64;
            close_at(conn.ws, status_code, reason, now_ms, wire_out);
            sent_ok = wire_out.len > 0 && send_all_transport(conn.tr, wire_out[..]);
        }
        if sent_ok && !conn.ws.close_received && drain_timeout_ms > 0 {
            ws_drain_peer_close(conn, drain_timeout_ms);
        }
    }
    if conn.open || net::is_connected(conn.tr) {
        conn.tr.close();
    }
    conn.tr = net::Transport.Disconnected;
    conn.ws.is_closed = true;
    conn.ws.close_sent = true;
    conn.negotiated_subprotocol.clear();
    conn.open = false;
    conn.tx_frag_is_text = false;
    conn.tx_utf8_state = 0;
    conn.rx_history.clear();
    conn.tx_history.clear();
    conn.rx_buf.clear();
}

inline fn is_clean_ws_close_code(code: u16) -> bool {
    return code == 0 || code == rfc::WS_STATUS_NORMAL ||
        code == rfc::WS_STATUS_GOING_AWAY || code == rfc::WS_STATUS_NO_STATUS;
}

inline fn is_ws_data_message(view: const WsMessageView&) -> bool {
    return view.is_valid &&
        (view.opcode == rfc::WS_OPCODE_TEXT || view.opcode == rfc::WS_OPCODE_BINARY);
}

// Inflates a compressed `permessage-deflate` WebSocket message view into `out_payload`,
// updating `rx_history` or emitting a close frame into `reply` on RFC 7692 / UTF-8 errors.
fn inflate_ws_pmd_payload(
    ws:          WebSocketSession&,
    rx_history:  u8[..32768]&,
    view:        const WsMessageView&,
    pmd_comp:    u8[>..]&,
    pmd_plain:   u8[>..]&,
    out_payload: u8[>..]&,
    reply:       u8[..256]&,
) -> bool {
    pmd_comp.clear();
    pmd_plain.clear();
    let raw_max = if ws.max_payload_length > 0 {
        min(ws.max_payload_length, 0x7FFFFFFFFFFFFFFF) as i64
    } else {
        WS_LIVE_UNLIMITED_PMD_CAP
    };
    let ratio_cap = max(WS_LIVE_MIN_PMD_CAP, goose_core::mul_sat_i64(view.payload.len, WS_LIVE_MAX_PMD_RATIO));
    let max_pay = min(raw_max, ratio_cap);
    guard ws.permessage_deflate && view.payload.len > 0 && max_pay > 0 else {
        close(ws, rfc::WS_STATUS_PROTOCOL_ERROR, "unexpected compressed frame", reply);
        return false;
    }

    let tail: u8[6] = [0x00, 0x00, 0xFF, 0xFF, 0x03, 0x00];
    pmd_comp.append(view.payload);
    pmd_comp.append(tail[..]);

    let rx_bits = if ws.is_client { ws.server_max_window_bits } else { ws.client_max_window_bits };
    let rx_win = realtime_internal::pmd_window_bits_to_bytes(rx_bits);
    let reset_rx = ws_should_reset_decompressor(ws);
    let dict = if reset_rx { "" } else { rx_history[..] };

    var inf_err, _ = core::inflate_ex(pmd_comp[..], pmd_plain, dict, max_pay, rx_win);
    if inf_err != core::CompressError.None && inf_err != core::CompressError.OutputBufferOverflow {
        pmd_plain.clear();
        inf_err, _ = core::inflate_ex(view.payload, pmd_plain, dict, max_pay, rx_win);
    }
    if inf_err == core::CompressError.OutputBufferOverflow {
        close(ws, rfc::WS_STATUS_MESSAGE_TOO_BIG, "compressed message exceeds max payload", reply);
        return false;
    }
    if inf_err != core::CompressError.None {
        close(ws, rfc::WS_STATUS_PROTOCOL_ERROR, "invalid permessage-deflate stream", reply);
        return false;
    }
    if view.opcode == rfc::WS_OPCODE_TEXT && !pmd_plain[..].validate_utf8() {
        close(ws, rfc::WS_STATUS_INVALID_PAYLOAD, "invalid UTF-8 in compressed text frame", reply);
        return false;
    }

    if reset_rx {
        rx_history.clear();
    } else {
        realtime_internal::update_pmd_window_history(rx_history, pmd_plain[..], rx_win);
    }
    out_payload.append(pmd_plain[..]);
    return true;
}

fn inflate_live_ws_pmd(
    conn:        WsConn&,
    view:        const WsMessageView&,
    pmd_comp:    u8[>..]&,
    pmd_plain:   u8[>..]&,
    out_payload: u8[>..]&,
    reply:       u8[..256]&,
) -> bool {
    let ok = inflate_ws_pmd_payload(conn.ws, conn.rx_history, view, pmd_comp, pmd_plain, out_payload, reply);
    if !ok && reply.len > 0 {
        let _ = send_all_transport(conn.tr, reply[..]);
    }
    return ok;
}

// Attempts to consume one buffered RFC 6455 frame from `conn.rx_buf`.
// Returns: `1` = data frame populated, `0` = clean close, `-1` = protocol error,
// `2` = control frame handled (keep reading), `3` = data fragment buffered, `-3` = need more bytes.
fn try_consume_buffered_ws_frame(
    conn:        WsConn&,
    out_opcode:  u8&,
    out_payload: u8[>..]&,
    reply:       u8[..256]&,
    pmd_comp:    u8[>..]&,
    pmd_plain:   u8[>..]&,
) -> i32 {
    guard conn.rx_buf.len >= 2 else { return -3; }
    let first_opcode = conn.rx_buf[0] & 0x0F;
    reply.clear();
    var view = WsMessageView { .. };
    let consumed, handled = consume_frame_view(conn.ws, conn.rx_buf[..], view, reply);
    guard handled && consumed > 0 else { return -3; }

    if reply.len > 0 { let _ = send_all_transport(conn.tr, reply[..]); }
    let is_data = is_ws_data_message(view);
    var pmd_ok = true;
    if is_data {
        out_opcode = view.opcode;
        if view.is_compressed {
            reply.clear();
            pmd_ok = inflate_live_ws_pmd(conn, view, pmd_comp, pmd_plain, out_payload, reply);
        } else {
            out_payload.append(view.payload);
        }
    }
    let is_frag_in_progress = !is_data && !rfc::is_ws_control_opcode(first_opcode) && conn.ws.frag_opcode != 0;
    conn.rx_buf.compact_wire_buffer(consumed);
    if !pmd_ok {
        conn.open = false;
        return -1;
    }
    if conn.ws.is_closed {
        conn.open = false;
        if is_data { return 1; }
        return if is_clean_ws_close_code(conn.ws.close_code) { 0 } else { -1 };
    }
    if is_data { return 1; }
    return if is_frag_in_progress { 3 } else { 2 };
}

// crap:ignore
fn calc_remaining_deadline_ms(start_ns: i64, timeout_ms: u32) -> u32, bool {
    if timeout_ms == 0 { return 0, true; }
    let budget_ns = goose_core::mul_sat_u64(timeout_ms, 1000000);
    let elapsed_ns = max(0, goose_core::sub_sat_i64(time_ns(), start_ns)) as u64;
    guard elapsed_ns < budget_ns else { return 0, false; }
    let rem_ns = goose_core::sub_sat_u64(budget_ns, elapsed_ns);
    let rem_ms = min(max(1, goose_core::add_sat_u64(rem_ns, 999999) / 1000000), timeout_ms);
    return rem_ms as u32, true;
}

fn read_ws_wire_chunk(conn: WsConn&, chunk: u8[4096]&, rem_ms: u32) -> i32 {
    let n = conn.tr.recv_slice(chunk[..], rem_ms);
    if n > 0 {
        guard n <= chunk.len else {
            conn.open = false;
            return -1;
        }
        if goose_core::add_sat_i64(conn.rx_buf.len, n) > WS_LIVE_MAX_RX_WIRE_BYTES {
            ws_close(conn, rfc::WS_STATUS_MESSAGE_TOO_BIG, "rx limit");
            return -1;
        }
        conn.rx_buf.append(chunk[..n]);
        return 1;
    }
    if n == -2 { return -2; }
    conn.open = false;
    // RFC 6455 Section 7.1.5: The WebSocket Connection Close Code - TCP EOF without a prior
    // Close frame, or with partial frame/fragment state, is an abnormal closure (1006), not clean.
    if n == 0 && conn.rx_buf.len == 0 && conn.ws.frag_opcode == 0 && conn.ws.close_received {
        return 0;
    }
    return -1;
}

// Receives the next TEXT or BINARY message (auto-replying to Ping and echoing Close).
// Enforces a bounded `timeout_ms` deadline across control frames to resist ping floods.
// Returns: `1` = message ready, `0` = clean close/EOF, `-2` = timeout, `-1` = error.
fn ws_recv_frame(
    conn:        WsConn&,
    out_opcode:  u8&,
    out_payload: u8[>..]&,
    timeout_ms:  u32 = 10000,
) -> i32 {
    out_opcode = 0;
    out_payload.clear();
    guard conn.open else { return 0; }

    let start_ns = time_ns();
    var ctrl_frames: i64       = 0;
    var frag_frames: i64       = 0;
    var reply:       u8[..256] = [];
    var chunk:       u8[4096]  = [0; 4096];
    var pmd_comp:    u8[>..]   = [];
    var pmd_plain:   u8[>..]   = [];
    let max_ctrl = WS_LIVE_MAX_CTRL_FRAMES as i64;
    let max_frag = WS_LIVE_MAX_FRAG_FRAMES as i64;

    loop {
        let step = try_consume_buffered_ws_frame(
            conn, out_opcode, out_payload, reply, pmd_comp, pmd_plain,
        );
        if step == 1 || step == 0 || step == -1 { return step; }
        if step == 3 {
            frag_frames += 1;
            guard frag_frames < max_frag else { return -2; }
            let _, has_frag_budget = calc_remaining_deadline_ms(start_ns, timeout_ms);
            guard has_frag_budget else { return -2; }
            continue;
        }
        if step == 2 {
            ctrl_frames += 1;
            guard ctrl_frames < max_ctrl else { return -2; }
            continue;
        }
        let rem_ms, has_budget = calc_remaining_deadline_ms(start_ns, timeout_ms);
        guard has_budget else { return -2; }
        let rd = read_ws_wire_chunk(conn, chunk, rem_ms);
        if rd != 1 { return rd; }
    }
    return -1;
}

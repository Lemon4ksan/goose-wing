// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// ============================================================================
// HTTP/2 edge framing and header/pseudo-header materialization helpers.
// ----------------------------------------------------------------------------
//   Split by protocol concern; shares the parent module namespace and imports.
//
// Usage:
//   Internal helpers are resolved through the parent package namespace.
// ============================================================================

namespace wing_http2;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core.math;
import core.io.nest;
import core.io.molt;
import core.time.duration;
import core.time.sim;
import core.time.token_bucket;
import core.crypto.ct;
import core.ufcs_base;
import rfc.h2;
import http.headers;
import .internal;
import .framing;
import .hpack;
import .connection;
import .server_session;
import .edge_session_state;
import .edge_session_ingress;
import .edge_session_outbound;

namespace core = wing_core;
namespace h2_internal = wing_h2_internal;
namespace http = wing_http;
namespace rfc = wing_rfc;

// ---- Low-Level Wire Framing Helpers (RFC 9113 Section 4 & Section 6) -----

fn append_edge_frame(
    slot:       H2EdgeSlot&,
    frame_type: u8,
    flags:      u8,
    stream_id:  u32,
    payload:    const u8[:],
) -> bool {
    let wo_idx = ensure_edge_wire_out(slot);
    guard wo_idx >= 0 && wo_idx < g_h2_edge_wire_outs.len else { return false; }
    let out .= g_h2_edge_wire_outs[wo_idx].value.buf;
    let needed = goose_core::add_sat_i64(rfc::H2_FRAME_HEADER_LEN, payload.len);
    guard goose_core::sub_sat_i64(out.cap, out.len) >= needed else {
        if out.len == 0 { release_edge_wire_out(slot); }
        return false;
    }
    let mark = out.len;
    var committed = false;
    defer if !committed {
        out.resize(mark);
        if mark == 0 { release_edge_wire_out(slot); }
    };
    let hdr = FrameHeader {
        length:     payload.len as u32,
        frame_type: frame_type,
        flags:      flags,
        stream_id:  stream_id & 0x7FFFFFFF,
    };
    encode_frame_header_to(hdr, out);
    guard out.len == goose_core::add_sat_i64(mark, rfc::H2_FRAME_HEADER_LEN) else {
        return false;
    }
    if payload.len > 0 {
        guard out.try_append(payload) else {
            return false;
        }
    }
    committed = true;
    return true;
}

// Encodes server initial HTTP/2 SETTINGS payload (4 x 6-byte entries).
//
// Example:
//   max_concurrent = 128, init_win = 65535
//   returns: out appends 24 bytes (or 30 bytes if enable_connect_protocol), true
fn encode_edge_settings_payload<B>(
    max_concurrent:          u32,
    init_win:                u32,
    out:                     B&,
    enable_connect_protocol: bool = false,
) -> bool {
    let mark = out.len;
    var committed = false;
    defer if !committed { out.resize(mark); };
    var p: u8[..30] = [];
    p.append_u16_be(rfc::H2_SETTING_MAX_CONCURRENT_STREAMS);
    p.append_u32_be(max_concurrent);
    p.append_u16_be(rfc::H2_SETTING_INITIAL_WINDOW_SIZE);
    p.append_u32_be(init_win);
    p.append_u16_be(rfc::H2_SETTING_MAX_FRAME_SIZE);
    p.append_u32_be(rfc::H2_DEFAULT_MAX_FRAME_SIZE);
    p.append_u16_be(rfc::H2_SETTING_MAX_HEADER_LIST_SIZE);
    p.append_u32_be(H2_EDGE_MAX_HEADER_LIST);
    if enable_connect_protocol {
        p.append_u16_be(rfc::H2_SETTING_ENABLE_CONNECT_PROTO);
        p.append_u32_be(1);
    }
    guard out.try_append(p[..]) else { return false; }
    committed = true;
    return true;
}

fn emit_initial_conn_window_update(slot: H2EdgeSlot&) {
    let init_w = slot.conn.local_initial_window_size as u64;
    let def_w: u64 = rfc::H2_DEFAULT_WINDOW_SIZE;
    guard init_w > def_w else { return; }
    let inc = goose_core::sub_sat_u64(init_w, def_w);
    if emit_edge_window_update(slot, 0, inc as u32) {
        slot.conn.conn_recv_window = goose_core::add_sat_i64(slot.conn.conn_recv_window, inc as i64);
    }
}

fn emit_server_initial_settings(slot: H2EdgeSlot&) -> bool {
    var payload: u8[..30] = [];
    guard encode_edge_settings_payload(
        slot.conn.max_concurrent_streams,
        slot.conn.local_initial_window_size as u32,
        payload,
        slot.conn.enable_connect_protocol != 0,
    ) else {
        return false;
    }
    guard append_edge_frame(slot, rfc::H2_FRAME_SETTINGS, rfc::H2_FLAG_NONE, 0, payload[..]) else {
        return false;
    }
    let _ = slot.pending_settings.try_push(H2PendingSettingsEntry { active: true, .. });
    emit_initial_conn_window_update(slot);
    return true;
}

fn emit_edge_window_update(slot: H2EdgeSlot&, stream_id: u32, increment: u32) -> bool {
    guard increment > 0 && increment <= rfc::H2_MAX_WINDOW_SIZE else { return false; }
    var p: u8[..4] = [];
    p.append_u32_be(increment & 0x7FFFFFFF);
    return append_edge_frame(slot, rfc::H2_FRAME_WINDOW_UPDATE, rfc::H2_FLAG_NONE, stream_id, p[..]);
}

fn emit_edge_rst_stream(slot: H2EdgeSlot&, stream_id: u32, error_code: u32) -> bool {
    guard stream_id > 0 else { return false; }
    var p: u8[..4] = [];
    p.append_u32_be(error_code);
    return append_edge_frame(slot, rfc::H2_FRAME_RST_STREAM, rfc::H2_FLAG_NONE, stream_id, p[..]);
}

fn emit_edge_ping(slot: H2EdgeSlot&, opaque_data: u64, ack: bool = false) -> bool {
    var p: u8[..8] = [];
    p.append_u64_be(opaque_data);
    let flags = if ack { rfc::H2_FLAG_ACK } else { rfc::H2_FLAG_NONE };
    return append_edge_frame(slot, rfc::H2_FRAME_PING, flags, 0, p[..]);
}

fn emit_edge_goaway_with_id(slot: H2EdgeSlot&, last_sid: u32, error_code: u32, mark_final: bool) -> bool {
    let clean_id = last_sid & 0x7FFFFFFF;
    var p: u8[..8] = [];
    p.append_u32_be(clean_id);
    p.append_u32_be(error_code);
    guard append_edge_frame(slot, rfc::H2_FRAME_GOAWAY, rfc::H2_FLAG_NONE, 0, p[..]) else {
        return false;
    }
    if mark_final {
        slot.conn.goaway_sent = true;
        slot.conn.goaway_last_stream_id = clean_id;
        slot.conn.goaway_error_code = error_code;
    }
    return true;
}

fn emit_edge_goaway(slot: H2EdgeSlot&, error_code: u32) -> bool {
    return emit_edge_goaway_with_id(slot, slot.conn.last_peer_stream_id, error_code, true);
}

fn fail_edge_connection(slot: H2EdgeSlot&, error_code: u32) -> bool {
    if !slot.conn_failed {
        slot.conn_failed = true;
        slot.conn.continuation_stream_id = 0;
        slot.refused_cont_stream_id = 0;
        clear_all_tx_queues(slot);
        release_edge_hdr_accum(slot);
        let _ = emit_edge_goaway(slot, error_code);
        let no_hdr = core::NestHandle { .. };
        let _ = enqueue_edge_event(
            slot, H2EdgeEventKind.ProtocolError, slot.conn.last_peer_stream_id, no_hdr, "", false, error_code,
        );
    }
    return false;
}

fn reject_edge_stream(slot: H2EdgeSlot&, stream_id: u32, error_code: u32) -> bool {
    let now_ms = current_edge_ms();
    guard core::token_bucket_consume(slot.conn.reset_limiter, now_ms) else {
        return fail_edge_connection(slot, rfc::H2_ERR_ENHANCE_YOUR_CALM);
    }
    let tx_idx, has_tx = find_stream_idx(slot.conn, stream_id);
    if has_tx {
        clear_stream_tx_queue(slot, tx_idx);
    }
    reset_stream(slot.conn, stream_id);
    guard emit_edge_rst_stream(slot, stream_id, error_code) else {
        return fail_edge_connection(slot, rfc::H2_ERR_INTERNAL_ERROR);
    }
    let no_hdr = core::NestHandle { .. };
    guard enqueue_edge_event(slot, H2EdgeEventKind.StreamReset, stream_id, no_hdr, "", false, error_code) else {
        return fail_edge_connection(slot, rfc::H2_ERR_ENHANCE_YOUR_CALM);
    }
    return true;
}

// ---- HTTP/2 Header & Pseudo-Header Materialization (RFC 9113 Section 8) --

inline fn is_forbidden_h2_field(raw_name: const u8[:]) -> bool {
    return rfc::is_connection_specific_header(raw_name) || raw_name.eq_ascii_fold("te");
}

fn append_edge_hdr_buf_entry(
    out_hb:      H2EdgeHdrBuf&,
    name:        const u8[:],
    val:         const u8[:],
    extra_flags: u8 = 0,
) -> bool {
    let trimmed = val.trim_lws();
    let needed = goose_core::add_sat_i64(name.len, trimmed.len);
    guard out_hb.entries.len < H2_EDGE_MAX_HEADER_ENTRIES &&
          goose_core::add_sat_i64(out_hb.raw.len, needed) <= http::MAX_OVERFLOW_RAW_BYTES else {
        return false;
    }
    let nb = out_hb.raw.len as u16;
    out_hb.raw.append(name);
    let ne = out_hb.raw.len as u16;
    out_hb.raw.append(trimmed);
    let ve = out_hb.raw.len as u16;
    let ent, _, _ = http::make_header_entry(
        name, trimmed, nb, ne, ne, ve, http::HEADER_SRC_STACK, extra_flags,
    );
    out_hb.entries.push(ent);
    return true;
}

fn copy_decoded_headers_to_hdr_buf_slices(
    decoded:       const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    out_hb:        H2EdgeHdrBuf&,
) -> bool {
    for &e in decoded.entries {
        let n = http::resolve_entry_name_buf(decoded.raw_buf[..], spill_raw, e);
        let v = http::resolve_entry_value_buf(decoded.raw_buf[..], spill_raw, e);
        guard append_edge_hdr_buf_entry(out_hb, n, v, e.flags & http::HEADER_FLAG_SENSITIVE) else {
            return false;
        }
    }
    for &e in spill_entries {
        let n = http::resolve_entry_name_buf(decoded.raw_buf[..], spill_raw, e);
        let v = http::resolve_entry_value_buf(decoded.raw_buf[..], spill_raw, e);
        guard append_edge_hdr_buf_entry(out_hb, n, v, e.flags & http::HEADER_FLAG_SENSITIVE) else {
            return false;
        }
    }
    return true;
}

// Builds a pooled `H2EdgeHdrBuf` containing validated HTTP/2 request pseudo-headers followed by regular headers.
//
// Example:
//   pseudo = PseudoHeaders { method: "GET", path: "/", .. }, decoded = HeaderMap { .. }
//   returns: out_hb has ":method" = "GET", ":path" = "/", true
fn build_request_event_hdr_buf_slices(
    pseudo:        const PseudoHeaders&,
    decoded:       const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    out_hb:        H2EdgeHdrBuf&,
) -> bool {
    out_hb.entries.clear();
    out_hb.raw.clear();
    var committed = false;
    defer if !committed {
        out_hb.entries.clear();
        if out_hb.raw.len > 0 {
            core::secure_zeroize_slice(out_hb.raw[..]);
        }
        out_hb.raw.clear();
    };
    if pseudo.has_method {
        guard append_edge_hdr_buf_entry(out_hb, ":method", pseudo.method[..]) else { return false; }
    }
    if pseudo.has_protocol {
        guard append_edge_hdr_buf_entry(out_hb, ":protocol", pseudo.protocol[..]) else { return false; }
    }
    if pseudo.has_scheme {
        guard append_edge_hdr_buf_entry(out_hb, ":scheme", pseudo.scheme[..]) else { return false; }
    }
    if pseudo.has_authority {
        guard append_edge_hdr_buf_entry(out_hb, ":authority", pseudo.authority[..]) else { return false; }
    }
    if pseudo.has_path {
        guard append_edge_hdr_buf_entry(out_hb, ":path", pseudo.path[..]) else { return false; }
    }
    guard copy_decoded_headers_to_hdr_buf_slices(decoded, spill_entries, spill_raw, out_hb) else {
        return false;
    }
    committed = true;
    return true;
}

inline fn normalize_edge_host_slice(raw: const u8[:]) -> const u8[:] {
    let trimmed = raw.trim_lws();
    guard trimmed.len > 0 else { return ""; }
    var host_only = trimmed;
    if trimmed[0] == '[' {
        let close_b = trimmed.index_of_byte(']');
        if close_b > 0 && close_b < trimmed.len {
            host_only = trimmed[..close_b + 1];
        }
    } else {
        let col = trimmed.last_index_of_byte(':');
        if col > 0 && col < trimmed.len {
            host_only = trimmed[..col];
        }
    }
    return if host_only.len > 1 && host_only[host_only.len - 1] == '.' {
        host_only[..^1]
    } else {
        host_only
    };
}

// RFC 9113 Section 8.5: Standard HTTP/2 CONNECT tunnels carry target host:port in :authority,
// not the proxy TLS SNI hostname, so skip the RFC 9110 §15.5.20 SNI mismatch check on CONNECT.
inline fn edge_request_conflicts_sni_slices(
    tls_sni:       const u8[:],
    pseudo:        const PseudoHeaders&,
    decoded:       const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
) -> bool {
    if pseudo.has_method && pseudo.method[..] == "CONNECT" && !pseudo.has_protocol {
        return false;
    }
    let sni_host = normalize_edge_host_slice(tls_sni);
    guard sni_host.len > 0 else { return false; }
    var raw_auth: const u8[:] = pseudo.authority[..];
    if raw_auth.len == 0 {
        raw_auth = http::find_header(decoded, "host");
    }
    if raw_auth.len == 0 {
        for &e in spill_entries {
            let n = http::resolve_entry_name_buf(decoded.raw_buf[..], spill_raw, e);
            if n == "host" {
                raw_auth = http::resolve_entry_value_buf(decoded.raw_buf[..], spill_raw, e);
                break;
            }
        }
    }
    let auth_host = normalize_edge_host_slice(raw_auth);
    guard auth_host.len > 0 else { return true; }
    return !auth_host.eq_ascii_fold(sni_host);
}

// Distinguishes initial response headers from trailing headers when encoding an outbound
// HTTP/2 header block in `encode_and_emit_edge_headers_snap`.
enum H2EdgeBlockKind {
    // Initial or informational response `HEADERS` block (emits `:status` pseudo-header).
    Headers,
    // Trailing `HEADERS` block after response body (omits `:status`; enforces trailer rules).
    Trailer,
}

fn encode_and_emit_edge_headers_snap(
    slot:          H2EdgeSlot&,
    stream_id:     u32,
    status_code:   i32,
    headers:       const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    end_stream:    bool,
    block_kind:    H2EdgeBlockKind,
) -> bool {
    let is_trailer = block_kind == H2EdgeBlockKind.Trailer;
    let saved_enc = slot.hpack_enc;
    let saved_pend = slot.hpack_enc_pending_size_update;
    let saved_min = slot.hpack_enc_pending_min_size;
    var committed = false;
    defer if !committed {
        slot.hpack_enc = saved_enc;
        slot.hpack_enc_pending_size_update = saved_pend;
        slot.hpack_enc_pending_min_size = saved_min;
    };

    g_h2_edge_hpack_scratch.clear();
    defer {
        if g_h2_edge_hpack_scratch.len > 0 {
            core::secure_zeroize_slice(g_h2_edge_hpack_scratch[..]);
        }
        g_h2_edge_hpack_scratch.clear();
    };
    guard encode_edge_response_hpack_slices(
        slot.hpack_enc,
        slot.hpack_enc_pending_size_update,
        slot.hpack_enc_pending_min_size,
        status_code,
        headers,
        spill_entries,
        spill_raw,
        g_h2_edge_hpack_scratch,
        is_trailer,
    ) else {
        return false;
    }
    guard emit_edge_header_fragments(slot, stream_id, g_h2_edge_hpack_scratch[..], end_stream) else {
        return false;
    }
    if !is_trailer && status_code >= 200 {
        let st_idx, st_found = find_stream_idx(slot.conn, stream_id);
        if st_found && st_idx >= 0 && st_idx < slot.conn.streams.len {
            slot.conn.streams[st_idx].response_headers_sent = true;
        }
    }
    if end_stream {
        close_local_stream(slot.conn, stream_id);
    }
    committed = true;
    return true;
}

fn encode_and_emit_edge_headers(
    slot:          H2EdgeSlot&,
    stream_id:     u32,
    status_code:   i32,
    headers:       const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    end_stream:    bool,
) -> bool {
    if slot.hpack_enc_pending_size_update {
        return encode_and_emit_edge_headers_snap(
            slot, stream_id, status_code, headers, spill_entries, spill_raw, end_stream,
            H2EdgeBlockKind.Headers,
        );
    }
    var undo = hpack_undo_begin(slot.hpack_enc);
    g_h2_edge_hpack_scratch.clear();
    defer {
        if g_h2_edge_hpack_scratch.len > 0 {
            core::secure_zeroize_slice(g_h2_edge_hpack_scratch[..]);
        }
        g_h2_edge_hpack_scratch.clear();
    };
    let fast_ok, enc_ok = encode_edge_response_hpack_logged(
        slot.hpack_enc, undo, status_code, headers, spill_entries, spill_raw,
        g_h2_edge_hpack_scratch, false,
    );
    if !fast_ok {
        hpack_undo_rollback(slot.hpack_enc, undo);
        return encode_and_emit_edge_headers_snap(
            slot, stream_id, status_code, headers, spill_entries, spill_raw, end_stream,
            H2EdgeBlockKind.Headers,
        );
    }
    if !enc_ok || !emit_edge_header_fragments(slot, stream_id, g_h2_edge_hpack_scratch[..], end_stream) {
        hpack_undo_rollback(slot.hpack_enc, undo);
        return false;
    }
    if status_code >= 200 {
        let st_idx, st_found = find_stream_idx(slot.conn, stream_id);
        if st_found && st_idx >= 0 && st_idx < slot.conn.streams.len {
            slot.conn.streams[st_idx].response_headers_sent = true;
        }
    }
    if end_stream {
        close_local_stream(slot.conn, stream_id);
    }
    return true;
}

fn encode_and_emit_edge_trailers(
    slot:          H2EdgeSlot&,
    stream_id:     u32,
    trailers:      const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
) -> bool {
    if slot.hpack_enc_pending_size_update {
        return encode_and_emit_edge_headers_snap(
            slot, stream_id, 0, trailers, spill_entries, spill_raw, true, H2EdgeBlockKind.Trailer,
        );
    }
    var undo = hpack_undo_begin(slot.hpack_enc);
    g_h2_edge_hpack_scratch.clear();
    defer {
        if g_h2_edge_hpack_scratch.len > 0 {
            core::secure_zeroize_slice(g_h2_edge_hpack_scratch[..]);
        }
        g_h2_edge_hpack_scratch.clear();
    };
    let fast_ok, enc_ok = encode_edge_response_hpack_logged(
        slot.hpack_enc, undo, 0, trailers, spill_entries, spill_raw,
        g_h2_edge_hpack_scratch, true,
    );
    if !fast_ok {
        hpack_undo_rollback(slot.hpack_enc, undo);
        return encode_and_emit_edge_headers_snap(
            slot, stream_id, 0, trailers, spill_entries, spill_raw, true, H2EdgeBlockKind.Trailer,
        );
    }
    if !enc_ok || !emit_edge_header_fragments(slot, stream_id, g_h2_edge_hpack_scratch[..], true) {
        hpack_undo_rollback(slot.hpack_enc, undo);
        return false;
    }
    close_local_stream(slot.conn, stream_id);
    return true;
}

fn emit_edge_misdirected_response(slot: H2EdgeSlot&, stream_id: u32) -> bool {
    let s_idx, found = find_stream_idx(slot.conn, stream_id);
    if found && s_idx >= 0 && s_idx < 128 &&
       (slot.stream_tx_fifo[s_idx].head >= 0 || slot.stream_tx_end[s_idx]) {
        return false;
    }
    let empty_hdrs = http::HeaderMap { .. };
    return encode_and_emit_edge_headers(
        slot, stream_id, rfc::STATUS_MISDIRECTED_REQUEST, empty_hdrs, empty_hdrs.entries[..0], "", true,
    );
}

fn queue_edge_hdr_event_slices(
    slot:          H2EdgeSlot&,
    sid:           u32,
    kind:          H2EdgeEventKind,
    end_stream:    bool,
    decoded:       const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    pseudo:        const PseudoHeaders&,
) -> bool {
    let h_slot = alloc_edge_hdr_buf();
    let h_idx = h_slot.slot_idx;
    guard h_slot.generation != 0 && h_idx >= 0 && h_idx < g_h2_edge_hdr_bufs.len else {
        return fail_edge_connection(slot, rfc::H2_ERR_ENHANCE_YOUR_CALM);
    }
    let ok_hdrs = if kind == H2EdgeEventKind.RequestEnd {
        copy_decoded_headers_to_hdr_buf_slices(
            decoded, spill_entries, spill_raw, g_h2_edge_hdr_bufs[h_idx].value,
        )
    } else {
        build_request_event_hdr_buf_slices(
            pseudo, decoded, spill_entries, spill_raw, g_h2_edge_hdr_bufs[h_idx].value,
        )
    };
    guard ok_hdrs else {
        free_edge_hdr_buf(h_slot);
        return reject_edge_stream(slot, sid, rfc::H2_ERR_ENHANCE_YOUR_CALM);
    }
    guard enqueue_edge_event(slot, kind, sid, h_slot, "", end_stream, 0) else {
        return fail_edge_connection(slot, rfc::H2_ERR_ENHANCE_YOUR_CALM);
    }
    return true;
}

fn commit_decoded_edge_headers(
    slot:          H2EdgeSlot&,
    sid:           u32,
    block_kind:    H2EdgeBlockKind,
    end_stream:    bool,
    rej_err:       u32,
    dec_err:       u32,
    pseudo:        const PseudoHeaders&,
    decoded:       const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
) -> bool {
    let is_trailer = block_kind == H2EdgeBlockKind.Trailer;
    if dec_err == rfc::H2_ERR_COMPRESSION_ERROR || dec_err == rfc::H2_ERR_ENHANCE_YOUR_CALM {
        return fail_edge_connection(slot, dec_err);
    }
    let hdr_err = if dec_err != rfc::H2_ERR_NO_ERROR { dec_err } else { rej_err };
    if hdr_err != rfc::H2_ERR_NO_ERROR {
        return reject_edge_stream(slot, sid, hdr_err);
    }
    if is_trailer {
        return queue_edge_hdr_event_slices(
            slot, sid, H2EdgeEventKind.RequestEnd, true, decoded, spill_entries, spill_raw, pseudo,
        );
    }
    // RFC 9113 Section 8.3.1: Request Pseudo-Header Fields - Requests must omit :status and carry :method.
    if pseudo.has_status || !pseudo.has_method {
        return reject_edge_stream(slot, sid, rfc::H2_ERR_PROTOCOL_ERROR);
    }
    // RFC 8441 Section 4: Using Extended CONNECT - Reject :protocol unless SETTINGS_ENABLE_CONNECT_PROTOCOL is enabled.
    if pseudo.has_protocol && slot.conn.enable_connect_protocol == 0 {
        return reject_edge_stream(slot, sid, rfc::H2_ERR_PROTOCOL_ERROR);
    }
    // RFC 9113 Section 8.1.1: Malformed Messages - Non-zero Content-Length on an END_STREAM HEADERS frame is malformed.
    if end_stream && pseudo.has_content_length && pseudo.content_length_val != 0 {
        return reject_edge_stream(slot, sid, rfc::H2_ERR_PROTOCOL_ERROR);
    }
    let s_idx, found = find_stream_idx(slot.conn, sid);
    if found && pseudo.has_content_length && s_idx >= 0 && s_idx < slot.conn.streams.len {
        slot.conn.streams[s_idx].declared_content_length = pseudo.content_length_val;
    }
    if edge_request_conflicts_sni_slices(slot.tls_sni[..], pseudo, decoded, spill_entries, spill_raw) {
        return emit_edge_misdirected_response(slot, sid);
    }
    return queue_edge_hdr_event_slices(
        slot, sid, H2EdgeEventKind.RequestHead, end_stream, decoded, spill_entries, spill_raw, pseudo,
    );
}

fn finalize_edge_header_block_spill(
    slot:       H2EdgeSlot&,
    sid:        u32,
    block_kind: H2EdgeBlockKind,
    end_stream: bool,
    rej_err:    u32,
    src_bytes:  const u8[:],
) -> bool {
    var pseudo = PseudoHeaders { is_trailer: block_kind == H2EdgeBlockKind.Trailer, .. };
    var decoded = http::HeaderMap { .. };
    var decoded_arena = http::OverflowArena { .. };
    defer {
        http::reset_overflow_arena(decoded_arena);
        core::secure_zeroize_slice(decoded.raw_buf[..]);
    };
    let dec_err = decode_hpack_to_map_spill(
        slot.conn.hpack_dec,
        src_bytes,
        pseudo,
        decoded,
        decoded_arena,
        slot.conn.max_header_list_size,
        true,
    );
    return commit_decoded_edge_headers(
        slot, sid, block_kind, end_stream, rej_err, dec_err,
        pseudo, decoded, decoded_arena.spill_entries[..], decoded_arena.spill_raw[..],
    );
}

fn finalize_edge_header_block_slice(slot: H2EdgeSlot&, src_bytes: const u8[:]) -> bool {
    let sid = slot.hdr_stream_id;
    let is_trailer = slot.hdr_is_trailer;
    let block_kind = if is_trailer { H2EdgeBlockKind.Trailer } else { H2EdgeBlockKind.Headers };
    let end_stream = slot.hdr_end_stream;
    let rej_err = slot.hdr_reject_err;
    slot.hdr_stream_id = 0;
    slot.hdr_reject_err = rfc::H2_ERR_NO_ERROR;

    if src_bytes.len > 4096 {
        return finalize_edge_header_block_spill(slot, sid, block_kind, end_stream, rej_err, src_bytes);
    }
    clear_pseudo_headers(g_h2_edge_dec_pseudo, false);
    g_h2_edge_dec_pseudo.is_trailer = is_trailer;
    g_h2_edge_dec_map.clear();
    g_h2_edge_dec_name.clear();
    g_h2_edge_dec_val.clear();
    defer {
        if g_h2_edge_dec_map.raw_buf.len > 0 {
            core::secure_zeroize_slice(g_h2_edge_dec_map.raw_buf[..]);
        }
        g_h2_edge_dec_map.clear();
        if g_h2_edge_dec_val.len > 0 {
            core::secure_zeroize_slice(g_h2_edge_dec_val[..]);
        }
        g_h2_edge_dec_val.clear();
        g_h2_edge_dec_name.clear();
        clear_pseudo_headers(g_h2_edge_dec_pseudo, false);
    };
    // RFC 9113 Section 4.3: Field Section Compression and Decompression - Keep HPACK table state synchronized.
    let dec_err = decode_hpack_to_map_with_scratch(
        slot.conn.hpack_dec,
        src_bytes,
        g_h2_edge_dec_pseudo,
        g_h2_edge_dec_map,
        g_h2_edge_dec_name,
        g_h2_edge_dec_val,
        slot.conn.max_header_list_size,
        true,
    );
    if (dec_err == rfc::H2_ERR_ENHANCE_YOUR_CALM || dec_err == rfc::H2_ERR_COMPRESSION_ERROR) &&
       slot.conn.max_header_list_size > 8192 {
        return finalize_edge_header_block_spill(slot, sid, block_kind, end_stream, rej_err, src_bytes);
    }
    return commit_decoded_edge_headers(
        slot, sid, block_kind, end_stream, rej_err, dec_err,
        g_h2_edge_dec_pseudo, g_h2_edge_dec_map, g_h2_edge_dec_map.entries[..0], "",
    );
}

fn finalize_edge_header_block(slot: H2EdgeSlot&) -> bool {
    let acc_idx = core::nest_lookup(g_h2_edge_hdr_accums[..], slot.header_accum_h);
    var src_bytes: const u8[:] = "";
    if acc_idx >= 0 && acc_idx < g_h2_edge_hdr_accums.len {
        let acc .= g_h2_edge_hdr_accums[acc_idx].value;
        let alen = acc.buf.len;
        if alen >= 0 && alen <= acc.buf.cap {
            src_bytes = acc.buf[..alen];
        }
    }
    let ok = finalize_edge_header_block_slice(slot, src_bytes);
    release_edge_hdr_accum(slot);
    return ok;
}

// RFC 7540 Section 5.3.1: Stream Dependencies - Returns PROTOCOL_ERROR if HEADERS+PRIORITY depends on itself.
inline fn headers_priority_self_dep_error(
    hdr:                   const FrameHeader&,
    payload:               const u8[:],
    no_rfc7540_priorities: bool,
) -> u32 {
    guard !no_rfc7540_priorities && (hdr.flags & rfc::H2_FLAG_PRIORITY) != 0 else {
        return rfc::H2_ERR_NO_ERROR;
    }
    let prio_off: i64 = if (hdr.flags & rfc::H2_FLAG_PADDED) != 0 { 1 } else { 0 };
    let dep_raw = goose_core::read_be_u32(payload, prio_off) & 0x7FFFFFFF;
    return if dep_raw == hdr.stream_id { rfc::H2_ERR_PROTOCOL_ERROR } else { rfc::H2_ERR_NO_ERROR };
}

fn ingest_edge_headers_or_continuation(
    slot:       H2EdgeSlot&,
    hdr:        const FrameHeader&,
    payload:    const u8[:],
    is_trailer: bool,
) -> bool {
    if hdr.frame_type == rfc::H2_FRAME_HEADERS {
        let hpack_frag, ext_err = extract_headers_frame_payload(hdr, payload, true);
        if ext_err != rfc::H2_ERR_NO_ERROR {
            return fail_edge_connection(slot, ext_err);
        }
        slot.hdr_stream_id = hdr.stream_id;
        slot.hdr_end_stream = (hdr.flags & rfc::H2_FLAG_END_STREAM) != 0;
        slot.hdr_is_trailer = is_trailer;
        slot.hdr_reject_err = headers_priority_self_dep_error(
            hdr, payload, slot.conn.no_rfc7540_priorities,
        );
        if (hdr.flags & rfc::H2_FLAG_END_HEADERS) != 0 {
            return finalize_edge_header_block_slice(slot, hpack_frag);
        }
        let acc_idx = ensure_edge_hdr_accum(slot);
        guard acc_idx >= 0 && acc_idx < g_h2_edge_hdr_accums.len else {
            return fail_edge_connection(slot, rfc::H2_ERR_ENHANCE_YOUR_CALM);
        }
        let acc .= g_h2_edge_hdr_accums[acc_idx].value.buf;
        acc.clear();
        guard acc.try_append(hpack_frag) else {
            return fail_edge_connection(slot, rfc::H2_ERR_ENHANCE_YOUR_CALM);
        }
        return true;
    }
    guard hdr.stream_id == slot.hdr_stream_id else {
        return fail_edge_connection(slot, rfc::H2_ERR_PROTOCOL_ERROR);
    }
    let acc_idx = ensure_edge_hdr_accum(slot);
    guard acc_idx >= 0 && acc_idx < g_h2_edge_hdr_accums.len else {
        return fail_edge_connection(slot, rfc::H2_ERR_ENHANCE_YOUR_CALM);
    }
    guard g_h2_edge_hdr_accums[acc_idx].value.buf.try_append(payload) else {
        return fail_edge_connection(slot, rfc::H2_ERR_ENHANCE_YOUR_CALM);
    }
    if (hdr.flags & rfc::H2_FLAG_END_HEADERS) != 0 {
        return finalize_edge_header_block(slot);
    }
    return true;
}

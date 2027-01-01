// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// ============================================================================
// HTTP/3 edge request header validation, decoding, and bidirectional stream handling.
// ----------------------------------------------------------------------------
//   Split by protocol concern; shares the parent module namespace and imports.
//
// Usage:
//   Internal helpers are resolved through the parent package namespace.
// ============================================================================

namespace wing_http3;

import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core.io.molt;
import core.io.nest;
import core.math;
import core.ufcs;
import http.headers;
import http.headers.lexical;
import http3.connection_internal;
import http3.framing;
import http3.internal;
import http3.qpack;
import http3.qpack_codec;
import http3.stream_internal;
import http3.types;
import quic.packet;
import rfc.http;
import rfc.h3_quic;
import .server_session;
import .edge_session_state;
import .edge_session_events;
import .edge_session_response;

namespace core = wing_core;
namespace h3_internal = wing_h3_internal;
namespace http = wing_http;
namespace rfc = wing_rfc;

fn is_valid_token_tchar(s: const u8[:]) -> bool {
    if s.len == 0 {
        return false;
    }
    for b in s {
        if !goose_core::is_tchar(b) {
            return false;
        }
    }
    return true;
}

fn validate_h3_connect_pseudo(slot: const H3EdgeSlot&, pseudo: const PseudoHeaders&) -> bool {
    if pseudo.has_protocol {
        // RFC 9114 Section 4.4: The CONNECT Method - Extended CONNECT requires enable_connect_protocol and token :protocol.
        if slot.local_settings.enable_connect_protocol == 0 {
            return false;
        }
        if !pseudo.has_scheme || !pseudo.has_path || !pseudo.has_authority {
            return false;
        }
        return is_valid_token_tchar(pseudo.protocol[..])
            && h3_internal::is_valid_uri_scheme(pseudo.scheme[..])
            && h3_internal::is_valid_h3_path_bytes(pseudo.path[..])
            && h3_internal::is_valid_authority_or_host(pseudo.authority[..]);
    }
    if pseudo.has_scheme || pseudo.has_path || !pseudo.has_authority {
        return false;
    }
    return h3_internal::is_valid_authority_or_host(pseudo.authority[..]);
}

fn validate_h3_request_pseudo(slot: const H3EdgeSlot&, pseudo: const PseudoHeaders&) -> bool {
    // RFC 9114 Section 4.3.1: Request Pseudo-Header Fields - Requests forbid :status.
    let method = pseudo.method[..];
    if pseudo.has_status || !pseudo.has_method || method.len == 0 {
        return false;
    }
    if !h3_internal::is_valid_http_method_token(method) {
        return false;
    }
    if method == "CONNECT" {
        return validate_h3_connect_pseudo(slot, pseudo);
    }
    // RFC 9220 Section 3: WebSockets Upgrade over HTTP/3 - Reject :protocol on non-CONNECT requests.
    if pseudo.has_protocol {
        return false;
    }
    let scheme = pseudo.scheme[..];
    let path = pseudo.path[..];
    if !pseudo.has_scheme || !pseudo.has_path || scheme.len == 0 || path.len == 0 {
        return false;
    }
    if !h3_internal::is_valid_uri_scheme(scheme) || !h3_internal::is_valid_h3_path_bytes(path) {
        return false;
    }
    if (path == "*" && method != "OPTIONS") || (path != "*" && path[0] != '/') {
        return false;
    }
    if pseudo.has_authority {
        let auth = pseudo.authority[..];
        return auth.len > 0 && h3_internal::is_valid_authority_or_host(auth);
    }
    return true;
}

fn append_h3_hdr_buf_entry(
    hdr_buf:      H3EdgeHdrBuf&,
    name:         const u8[:],
    val:          const u8[:],
    is_sensitive: bool,
) -> bool {
    guard hdr_buf.entries.len < H3_EDGE_MAX_HEADER_ENTRIES else { return false; };
    let trimmed = val.trim_lws();
    let needed = goose_core::add_sat_i64(name.len, trimmed.len);
    let next_raw = goose_core::add_sat_i64(hdr_buf.raw.len, needed);
    guard next_raw <= (H3_EDGE_COOKIE_BUF_CAP as i64) else { return false; };
    let saved_len = hdr_buf.raw.len;
    guard hdr_buf.raw.try_append(name) else { return false; };
    let n_end = hdr_buf.raw.len;
    guard hdr_buf.raw.try_append(trimmed) else {
        hdr_buf.raw.resize(saved_len);
        return false;
    };
    let v_end = hdr_buf.raw.len;
    let flags: u8 = if is_sensitive { http::HEADER_FLAG_SENSITIVE } else { 0 };
    let ent, _wk, _h = http::make_header_entry(
        name,
        trimmed,
        saved_len as u16,
        n_end as u16,
        n_end as u16,
        v_end as u16,
        http::HEADER_SRC_STACK,
        flags,
    );
    guard hdr_buf.entries.try_push(ent) else {
        hdr_buf.raw.resize(saved_len);
        return false;
    };
    return true;
}

fn append_pseudo_headers_to_buf(pseudo: const PseudoHeaders&, out_buf: H3EdgeHdrBuf&) -> bool {
    guard append_h3_hdr_buf_entry(out_buf, ":method", pseudo.method[..], false) else { return false; };
    if pseudo.has_scheme {
        guard append_h3_hdr_buf_entry(out_buf, ":scheme", pseudo.scheme[..], false) else { return false; };
    }
    if pseudo.has_authority {
        guard append_h3_hdr_buf_entry(out_buf, ":authority", pseudo.authority[..], false) else { return false; };
    }
    if pseudo.has_path {
        guard append_h3_hdr_buf_entry(out_buf, ":path", pseudo.path[..], false) else { return false; };
    }
    if pseudo.has_protocol {
        guard append_h3_hdr_buf_entry(out_buf, ":protocol", pseudo.protocol[..], false) else { return false; };
    }
    return true;
}

fn validate_edge_req_host_or_cl(
    name:     const u8[:],
    val:      const u8[:],
    pseudo:   const PseudoHeaders&,
    st_idx:   i64,
    has_host: bool&,
) -> bool {
    if name == "host" {
        if has_host || val.len == 0 || !h3_internal::is_valid_authority_or_host(val) {
            return false;
        }
        has_host = true;
        return !pseudo.has_authority || val.eq_ascii_fold(pseudo.authority[..]);
    }
    if name == "content-length" {
        guard st_idx >= 0 && st_idx < g_h3_edge_streams.len else { return false; }
        let st .= g_h3_edge_streams[st_idx].value;
        let cl_val, cl_ok = val.parse_u64_dec();
        if !cl_ok || (st.has_content_length && st.expected_content_length != cl_val) {
            return false;
        }
        st.has_content_length = true;
        st.expected_content_length = cl_val;
    }
    return true;
}

fn is_valid_edge_field_common(name: const u8[:], val: const u8[:]) -> bool {
    if name.len == 0 || name[0] == ':' || !http::is_valid_header_name_h2(name) {
        return false;
    }
    if h3_internal::has_ctl_chars(val) || h3_internal::is_forbidden_connection_header(name, val) {
        return false;
    }
    return !(name == "te" && val != "trailers");
}

fn validate_edge_req_field(
    name:     const u8[:],
    val:      const u8[:],
    pseudo:   const PseudoHeaders&,
    st_idx:   i64,
    has_host: bool&,
) -> bool {
    guard is_valid_edge_field_common(name, val) else { return false; }
    return validate_edge_req_host_or_cl(name, val, pseudo, st_idx, has_host);
}

fn coalesce_edge_cookie(val: const u8[:], cookie_buf: u8[>..]&, has_cookie: bool&) -> bool {
    // RFC 9114 Section 4.2.1: Field Compression - Coalesce split Cookie header fields with "; ".
    let sep_len: i64 = if has_cookie { 2 } else { 0 };
    let next_len = goose_core::add_sat_i64(cookie_buf.len, goose_core::add_sat_i64(sep_len, val.len));
    guard (next_len as u64) <= H3_EDGE_COOKIE_BUF_CAP else { return false; };
    if has_cookie {
        guard cookie_buf.try_append("; ") else { return false; };
    }
    guard cookie_buf.try_append(val) else { return false; };
    has_cookie = true;
    return true;
}

fn build_edge_request_entry_list(
    entries:          const http::HeaderEntry[:],
    raw_buf:          const u8[:],
    spill_raw:        const u8[:],
    pseudo:           const PseudoHeaders&,
    st_idx:           i64,
    out_buf:          H3EdgeHdrBuf&,
    has_host:         bool&,
    has_cookie:       bool&,
    cookie_sensitive: bool&,
) -> u64 {
    for &ent in entries {
        let name = http::resolve_entry_name_buf(raw_buf, spill_raw, ent);
        let val = http::resolve_entry_value_buf(raw_buf, spill_raw, ent);
        let is_sens = http::is_sensitive(ent);
        guard validate_edge_req_field(name, val, pseudo, st_idx, has_host) else {
            return rfc::H3_ERR_MESSAGE_ERROR;
        };
        if name == "cookie" {
            if is_sens {
                cookie_sensitive = true;
            }
            guard coalesce_edge_cookie(val, g_h3_edge_cookie_scratch, has_cookie) else {
                return rfc::H3_ERR_EXCESSIVE_LOAD;
            };
            continue;
        }
        guard append_h3_hdr_buf_entry(out_buf, name, val, is_sens) else {
            return rfc::H3_ERR_EXCESSIVE_LOAD;
        };
    }
    return rfc::H3_ERR_NO_ERROR;
}

fn build_edge_request_entries(
    raw_hdrs:      const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    pseudo:        const PseudoHeaders&,
    st_idx:        i64,
    out_buf:       H3EdgeHdrBuf&,
    has_host:      bool&,
) -> u64 {
    g_h3_edge_cookie_scratch.clear();
    defer zero_clear(g_h3_edge_cookie_scratch);
    var has_cookie = false;
    var cookie_sensitive = false;

    let err1 = build_edge_request_entry_list(
        raw_hdrs.entries[..], raw_hdrs.raw_buf[..], spill_raw, pseudo, st_idx,
        out_buf, has_host, has_cookie, cookie_sensitive,
    );
    guard err1 == rfc::H3_ERR_NO_ERROR else { return err1; }
    if spill_entries.len > 0 {
        let err2 = build_edge_request_entry_list(
            spill_entries, raw_hdrs.raw_buf[..], spill_raw, pseudo, st_idx,
            out_buf, has_host, has_cookie, cookie_sensitive,
        );
        guard err2 == rfc::H3_ERR_NO_ERROR else { return err2; }
    }
    if has_cookie {
        guard append_h3_hdr_buf_entry(
            out_buf,
            "cookie",
            g_h3_edge_cookie_scratch[..],
            cookie_sensitive,
        ) else {
            return rfc::H3_ERR_EXCESSIVE_LOAD;
        };
    }
    return rfc::H3_ERR_NO_ERROR;
}

fn validate_and_build_edge_request_headers(
    slot:          const H3EdgeSlot&,
    pseudo:        const PseudoHeaders&,
    raw_hdrs:      const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    st_idx:        i64,
    out_buf:       H3EdgeHdrBuf&,
) -> u64 {
    guard validate_h3_request_pseudo(slot, pseudo) else {
        return rfc::H3_ERR_MESSAGE_ERROR;
    }
    guard append_pseudo_headers_to_buf(pseudo, out_buf) else {
        return rfc::H3_ERR_EXCESSIVE_LOAD;
    }
    var has_host = false;
    let entry_err = build_edge_request_entries(
        raw_hdrs,
        spill_entries,
        spill_raw,
        pseudo,
        st_idx,
        out_buf,
        has_host,
    );
    if entry_err != rfc::H3_ERR_NO_ERROR {
        return entry_err;
    }
    let method = pseudo.method[..];
    let scheme = pseudo.scheme[..];
    let needs_auth = scheme.eq_ascii_fold("http") || scheme.eq_ascii_fold("https");
    if !pseudo.has_authority && !has_host && method != "CONNECT" && needs_auth {
        return rfc::H3_ERR_MESSAGE_ERROR;
    }
    return rfc::H3_ERR_NO_ERROR;
}

fn validate_and_build_edge_trailer_list(
    entries:   const http::HeaderEntry[:],
    raw_buf:   const u8[:],
    spill_raw: const u8[:],
    out_buf:   H3EdgeHdrBuf&,
) -> u64 {
    for &ent in entries {
        let name = http::resolve_entry_name_buf(raw_buf, spill_raw, ent);
        let val = http::resolve_entry_value_buf(raw_buf, spill_raw, ent);
        guard is_valid_edge_field_common(name, val) else {
            return rfc::H3_ERR_MESSAGE_ERROR;
        }
        guard append_h3_hdr_buf_entry(out_buf, name, val, http::is_sensitive(ent)) else {
            return rfc::H3_ERR_EXCESSIVE_LOAD;
        };
    }
    return rfc::H3_ERR_NO_ERROR;
}

fn validate_and_build_edge_trailers(
    pseudo:        const PseudoHeaders&,
    raw_hdrs:      const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    out_buf:       H3EdgeHdrBuf&,
) -> u64 {
    if pseudo.has_method || pseudo.has_scheme || pseudo.has_authority
        || pseudo.has_path || pseudo.has_protocol || pseudo.has_status
    {
        return rfc::H3_ERR_MESSAGE_ERROR;
    }
    let err1 = validate_and_build_edge_trailer_list(
        raw_hdrs.entries[..], raw_hdrs.raw_buf[..], spill_raw, out_buf,
    );
    guard err1 == rfc::H3_ERR_NO_ERROR else { return err1; }
    if spill_entries.len > 0 {
        return validate_and_build_edge_trailer_list(
            spill_entries, raw_hdrs.raw_buf[..], spill_raw, out_buf,
        );
    }
    return rfc::H3_ERR_NO_ERROR;
}

fn enqueue_edge_headers_event(
    slot_idx: i64,
    st_idx:   i64,
    h_idx:    i64,
    role:     H3EdgeSectionRole,
    end_now:  bool,
) -> bool {
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len && st_idx >= 0 && st_idx < g_h3_edge_streams.len else {
        return false;
    }
    let st .= g_h3_edge_streams[st_idx].value;
    if role == H3EdgeSectionRole.Request {
        guard enqueue_h3_event(slot_idx, H3EdgeEventKind.RequestHead, st.stream_id, h_idx, -1, end_now, 0) else {
            return emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_EXCESSIVE_LOAD);
        }
        st.msg_phase = H3EdgeMsgPhase.ReadingBody;
        if end_now { st.finished = true; }
        return true;
    }
    st.msg_phase = H3EdgeMsgPhase.ExpectEofAfterTrailers;
    if !end_now {
        st.deferred_trailers_idx = h_idx;
        return true;
    }
    guard enqueue_h3_event(slot_idx, H3EdgeEventKind.RequestEnd, st.stream_id, h_idx, -1, true, 0) else {
        return emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_EXCESSIVE_LOAD);
    }
    st.finished = true;
    return true;
}

fn deliver_edge_headers_section(
    slot_idx:      i64,
    st_idx:        i64,
    pseudo:        const PseudoHeaders&,
    raw_hdrs:      const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    role:          H3EdgeSectionRole,
    at_msg_end:    H3EdgeEndFlag,
) -> bool {
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len && st_idx >= 0 && st_idx < g_h3_edge_streams.len else {
        return false;
    }
    let slot .= g_h3_edge_slots[slot_idx].value;
    let st .= g_h3_edge_streams[st_idx].value;
    let h_idx = alloc_h3_hdr_buf();
    guard h_idx >= 0 && h_idx < g_h3_edge_hdr_bufs.len else {
        return emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_EXCESSIVE_LOAD);
    }
    let build_err = if role == H3EdgeSectionRole.Request {
        validate_and_build_edge_request_headers(
            slot, pseudo, raw_hdrs, spill_entries, spill_raw, st_idx, g_h3_edge_hdr_bufs[h_idx].value,
        )
    } else {
        validate_and_build_edge_trailers(
            pseudo, raw_hdrs, spill_entries, spill_raw, g_h3_edge_hdr_bufs[h_idx].value,
        )
    };
    if build_err != rfc::H3_ERR_NO_ERROR {
        free_h3_hdr_buf(h_idx);
        return emit_h3_stream_reset(slot_idx, st_idx, build_err);
    }
    if role == H3EdgeSectionRole.Request && pseudo.method[..] == "CONNECT" {
        st.is_connect = true;
    }
    let end_now = at_msg_end == H3EdgeEndFlag.Fin;
    // RFC 9114 Section 4.1: HTTP Message Framing - Verify Content-Length at message completion or trailers.
    let cl_bad = if role == H3EdgeSectionRole.Request {
        end_now && st.has_content_length && st.expected_content_length != 0
    } else {
        st.has_content_length && st.body_bytes_received != st.expected_content_length
    };
    if cl_bad {
        free_h3_hdr_buf(h_idx);
        return emit_h3_stream_reset(slot_idx, st_idx, rfc::H3_ERR_MESSAGE_ERROR);
    }
    return enqueue_edge_headers_event(slot_idx, st_idx, h_idx, role, end_now);
}

fn finish_decoded_h3_headers_section(
    slot_idx:      i64,
    st_idx:        i64,
    section:       const u8[:],
    qerr:          QpackError,
    pseudo:        const PseudoHeaders&,
    raw_hdrs:      const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    role:          H3EdgeSectionRole,
    at_msg_end:    H3EdgeEndFlag,
) -> bool, bool {
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len && st_idx >= 0 && st_idx < g_h3_edge_streams.len else {
        return false, false;
    }
    let slot .= g_h3_edge_slots[slot_idx].value;
    let st .= g_h3_edge_streams[st_idx].value;
    if qerr == QpackError.StreamBlocked {
        return true, true;
    }
    if qerr == QpackError.MessageError {
        return false, emit_h3_stream_reset(slot_idx, st_idx, rfc::H3_ERR_MESSAGE_ERROR);
    }
    if qerr == QpackError.HeaderListTooLarge {
        return false, emit_h3_stream_reset(slot_idx, st_idx, rfc::H3_ERR_EXCESSIVE_LOAD);
    }
    if qerr != QpackError.None {
        return false, emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_QPACK_DECOMPRESSION_FAILED);
    }
    let ric, r_err = decode_qpack_section_ric(slot.qpack_dec_table, section);
    if r_err == QpackError.None && ric > 0 {
        let ub_idx = ensure_h3_uni_bufs(slot);
        let enc_ok = ub_idx >= 0 && ub_idx < g_h3_edge_uni_bufs.len &&
            encode_qpack_section_ack(g_h3_edge_uni_bufs[ub_idx].value.qdec_tx_buf, st.stream_id);
        if enc_ok {
            if ric > slot.qpack_dec_acked_count {
                slot.qpack_dec_acked_count = ric;
            }
        } else {
            guard slot.pending_qpack_acks.try_push(st.stream_id) &&
                  slot.pending_qpack_ack_rics.try_push(ric) else {
                return false, emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_EXCESSIVE_LOAD);
            }
        }
    }
    return false, deliver_edge_headers_section(
        slot_idx, st_idx, pseudo, raw_hdrs, spill_entries, spill_raw, role, at_msg_end,
    );
}

// Decodes an oversized (>4 KiB or >8 KiB expanded) QPACK field section using a 64 KiB
// `http::OverflowArena` spill buffer and delivers request or trailer headers.
//
// Example:
//   section = [0x00, 0x00, ... (>8 KiB)], role = Request, at_msg_end = Fin
//   returns: blocked = false, ok = true (spills oversized entries into H3EdgeHdrBuf)
fn decode_and_deliver_headers_section_spill(
    slot_idx:   i64,
    st_idx:     i64,
    section:    const u8[:],
    role:       H3EdgeSectionRole,
    at_msg_end: H3EdgeEndFlag,
) -> bool, bool {
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len && st_idx >= 0 && st_idx < g_h3_edge_streams.len else {
        return false, false;
    }
    let slot .= g_h3_edge_slots[slot_idx].value;
    let st .= g_h3_edge_streams[st_idx].value;
    var pseudo = PseudoHeaders { is_trailer: role == H3EdgeSectionRole.Trailers, .. };
    var raw_hdrs = http::HeaderMap { .. };
    var raw_arena = http::OverflowArena { .. };
    defer {
        http::reset_overflow_arena(raw_arena);
        zero_clear(raw_hdrs.raw_buf);
    };
    let qerr = decode_or_track_blocked_qpack_to_map_spill(
        slot.qpack_dec_table,
        st.stream_id,
        section,
        pseudo,
        raw_hdrs,
        raw_arena,
        slot.local_settings.max_field_section_size,
    );
    return finish_decoded_h3_headers_section(
        slot_idx, st_idx, section, qerr, pseudo, raw_hdrs,
        raw_arena.spill_entries[..], raw_arena.spill_raw[..], role, at_msg_end,
    );
}

// Decodes a QPACK field section into `out_ev` request or trailer headers, blocking if dynamic
// table entries have not yet arrived (RFC 9114 Section 4.1.2, RFC 9204 Section 2.2.1).
//
// Example:
//   section = [0x00, 0x00, 0xD1, ...], role = Request, at_msg_end = Fin
//   returns: blocked = false, ok = true (queues RequestHead with end_stream = true)
fn decode_and_deliver_headers_section(
    slot_idx:   i64,
    st_idx:     i64,
    section:    const u8[:],
    role:       H3EdgeSectionRole,
    at_msg_end: H3EdgeEndFlag,
) -> bool, bool {
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len && st_idx >= 0 && st_idx < g_h3_edge_streams.len else {
        return false, false;
    }
    if section.len > 4096 {
        return decode_and_deliver_headers_section_spill(slot_idx, st_idx, section, role, at_msg_end);
    }
    let slot .= g_h3_edge_slots[slot_idx].value;
    let st .= g_h3_edge_streams[st_idx].value;
    h3_internal::clear_h3_pseudo_headers(g_h3_edge_dec_pseudo, false);
    g_h3_edge_dec_pseudo.is_trailer = role == H3EdgeSectionRole.Trailers;
    g_h3_edge_dec_map.clear();
    g_h3_edge_dec_val.clear();
    defer {
        zero_clear(g_h3_edge_dec_map.raw_buf);
        g_h3_edge_dec_map.clear();
        zero_clear(g_h3_edge_dec_val);
        h3_internal::clear_h3_pseudo_headers(g_h3_edge_dec_pseudo, false);
    };
    let qerr = decode_or_track_blocked_qpack_to_map_with_scratch(
        slot.qpack_dec_table,
        st.stream_id,
        section,
        g_h3_edge_dec_pseudo,
        g_h3_edge_dec_map,
        g_h3_edge_dec_val,
        slot.local_settings.max_field_section_size,
    );
    if (qerr == QpackError.HeaderListTooLarge || qerr == QpackError.DecompressionFailed) &&
       slot.local_settings.max_field_section_size > 8192 {
        return decode_and_deliver_headers_section_spill(slot_idx, st_idx, section, role, at_msg_end);
    }
    return finish_decoded_h3_headers_section(
        slot_idx, st_idx, section, qerr, g_h3_edge_dec_pseudo, g_h3_edge_dec_map,
        g_h3_edge_dec_map.entries[..0], "", role, at_msg_end,
    );
}

fn push_blocked_chunk(st_idx: i64, chunk: const u8[:]) -> bool {
    let c_idx = alloc_h3_chunk();
    guard c_idx >= 0 && c_idx < g_h3_edge_chunks.len else { return false; }
    guard g_h3_edge_chunks[c_idx].value.buf.try_append(chunk) else {
        free_h3_chunk(c_idx);
        return false;
    };
    guard st_idx >= 0 && st_idx < g_h3_edge_streams.len else {
        free_h3_chunk(c_idx);
        return false;
    }
    let st .= g_h3_edge_streams[st_idx].value;
    st.blocked_bytes += chunk.len as u64;
    let prev_tail = st.blocked_tail;
    if prev_tail >= 0 && prev_tail < g_h3_edge_chunks.len {
        g_h3_edge_chunks[prev_tail].value.next_chunk = c_idx;
    } else {
        st.blocked_head = c_idx;
    }
    st.blocked_tail = c_idx;
    return true;
}

fn fill_blocked_tail_chunk(st_idx: i64, tail: const u8[:]) -> i64, bool {
    guard st_idx >= 0 && st_idx < g_h3_edge_streams.len else { return 0, false; }
    let st .= g_h3_edge_streams[st_idx].value;
    let bt = st.blocked_tail;
    guard bt >= 0 && bt < g_h3_edge_chunks.len && tail.len > 0 else { return 0, true; }
    let tail_ch .= g_h3_edge_chunks[bt].value;
    let take = min(max(tail_ch.buf.cap - tail_ch.buf.len, 0), tail.len);
    guard take > 0 else { return 0, true; }
    guard take <= tail.len && tail_ch.buf.try_append(tail[..take]) else { return 0, false; }
    st.blocked_bytes += take as u64;
    return take, true;
}

fn push_blocked_chunk_step(st_idx: i64, tail: const u8[:], off: i64&) -> bool {
    let cur = off;
    guard cur >= 0 && cur < tail.len else { return false; }
    let take = min((H3_EDGE_DATA_CHUNK_CAP as i64), tail.len - cur);
    let end_i = cur + take;
    guard take > 0 && end_i >= cur && end_i <= tail.len else { return false; }
    guard push_blocked_chunk(st_idx, tail[cur..end_i]) else { return false; }
    off = end_i;
    return true;
}

fn queue_stream_blocked_tail(st_idx: i64, tail: const u8[:], end_flag: H3EdgeEndFlag) -> bool {
    guard st_idx >= 0 && st_idx < g_h3_edge_streams.len else { return false; }
    let st .= g_h3_edge_streams[st_idx].value;
    guard goose_core::add_sat_u64(st.blocked_bytes, tail.len as u64) <= H3_EDGE_MAX_BLOCKED_BYTES_PER_STREAM else {
        return false;
    }
    var off, ok_tail = fill_blocked_tail_chunk(st_idx, tail);
    guard ok_tail else { return false; }
    for _ in tail.len {
        if off >= tail.len { break; }
        guard push_blocked_chunk_step(st_idx, tail, off) else { return false; }
    }
    if end_flag == H3EdgeEndFlag.Fin {
        st.blocked_has_fin = true;
    }
    return true;
}

fn ensure_stream_hdr_accum(slot_idx: i64, st_idx: i64) -> i64 {
    guard st_idx >= 0 && st_idx < g_h3_edge_streams.len else { return -1; }
    let st .= g_h3_edge_streams[st_idx].value;
    if st.hdr_accum_idx < 0 {
        st.hdr_accum_idx = alloc_h3_hdr_accum();
    }
    let acc_i = st.hdr_accum_idx;
    if acc_i < 0 || acc_i >= g_h3_edge_hdr_accums.len {
        let _ = emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_EXCESSIVE_LOAD);
        return -1;
    }
    return acc_i;
}

fn enter_stream_blocked(
    slot_idx: i64,
    st_idx:   i64,
    section:  const u8[:],
    role:     H3EdgeSectionRole,
    tail:     const u8[:],
    end_flag: H3EdgeEndFlag,
) -> bool {
    guard st_idx >= 0 && st_idx < g_h3_edge_streams.len else { return false; }
    let st .= g_h3_edge_streams[st_idx].value;
    if st.hdr_accum_idx < 0 {
        let acc_i = ensure_stream_hdr_accum(slot_idx, st_idx);
        guard acc_i >= 0 && acc_i < g_h3_edge_hdr_accums.len else { return false; }
        guard g_h3_edge_hdr_accums[acc_i].value.buf.try_append(section) else {
            return emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_EXCESSIVE_LOAD);
        };
    }
    st.blocked_on_qpack = true;
    st.blocked_is_trailers = role == H3EdgeSectionRole.Trailers;
    guard queue_stream_blocked_tail(st_idx, tail, end_flag) else {
        return emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_EXCESSIVE_LOAD);
    };
    return true;
}

fn begin_bidi_headers_accum(
    slot_idx:    i64,
    st_idx:      i64,
    payload_len: u64,
    avail:       u64,
    rem_data:    const u8[:],
) -> bool {
    guard st_idx >= 0 && st_idx < g_h3_edge_streams.len else { return false; }
    let st .= g_h3_edge_streams[st_idx].value;
    let acc_i = ensure_stream_hdr_accum(slot_idx, st_idx);
    guard acc_i >= 0 && acc_i < g_h3_edge_hdr_accums.len else { return false; }
    let accum .= g_h3_edge_hdr_accums[acc_i].value;
    accum.buf.clear();
    guard accum.buf.try_append(rem_data) else {
        return emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_EXCESSIVE_LOAD);
    };
    st.frame_remaining = goose_core::sub_sat_u64(payload_len, avail);
    st.stage = H3EdgeBidiStage.ReadHeadersPayload;
    return true;
}

fn deliver_bidi_headers_payload(
    slot_idx:    i64,
    st_idx:      i64,
    rem:         const u8[:],
    payload_len: u64,
    role:        H3EdgeSectionRole,
    end_flag:    H3EdgeEndFlag,
) -> bool {
    let plen_i = payload_len as i64;
    guard plen_i >= 0 && plen_i <= rem.len else { return false; }
    let section = rem[..plen_i];
    let tail = rem[plen_i..];
    let at_end = if end_flag == H3EdgeEndFlag.Fin && tail.len == 0 {
        H3EdgeEndFlag.Fin
    } else {
        H3EdgeEndFlag.Open
    };
    let blocked, ok = decode_and_deliver_headers_section(slot_idx, st_idx, section, role, at_end);
    if !ok {
        return false;
    }
    if blocked {
        return enter_stream_blocked(slot_idx, st_idx, section, role, tail, end_flag);
    }
    return true;
}

// Starts decoding a bidi HEADERS section or begins accumulating split payload bytes.
// Advances `pos` past any consumed payload bytes.
//
// Example:
//   payload_len = 4, data = "\x00\x00\xD1\xD7", pos = 0
//   returns: ok = true, pos = 4 (delivers RequestHead)
fn start_bidi_headers_frame(
    slot_idx:    i64,
    st_idx:      i64,
    payload_len: u64,
    data:        const u8[:],
    pos:         i64&,
    end_flag:    H3EdgeEndFlag,
) -> bool {
    guard st_idx >= 0 && st_idx < g_h3_edge_streams.len else { return false; }
    let st .= g_h3_edge_streams[st_idx].value;
    if st.msg_phase == H3EdgeMsgPhase.ExpectEofAfterTrailers ||
       st.connect_tunnel_open {
        return emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_FRAME_UNEXPECTED);
    }
    if payload_len > H3_EDGE_HDR_SECTION_CAP {
        return emit_h3_stream_reset(slot_idx, st_idx, rfc::H3_ERR_EXCESSIVE_LOAD);
    }
    let role = if st.msg_phase == H3EdgeMsgPhase.ExpectHeaders {
        H3EdgeSectionRole.Request
    } else {
        H3EdgeSectionRole.Trailers
    };
    let cur = pos;
    guard cur >= 0 && cur <= data.len else { return false; }
    let rem = data[cur..];
    if (rem.len as u64) < payload_len {
        guard begin_bidi_headers_accum(slot_idx, st_idx, payload_len, rem.len as u64, rem) else {
            return false;
        }
        pos = data.len;
        return true;
    }
    pos = goose_core::add_sat_i64(cur, payload_len as i64);
    return deliver_bidi_headers_payload(slot_idx, st_idx, rem, payload_len, role, end_flag);
}

fn start_bidi_data_frame(
    slot_idx:    i64,
    st_idx:      i64,
    payload_len: u64,
    rem_avail:   u64,
    end_flag:    H3EdgeEndFlag,
) -> bool {
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len && st_idx >= 0 && st_idx < g_h3_edge_streams.len else {
        return false;
    }
    let st .= g_h3_edge_streams[st_idx].value;
    if st.msg_phase != H3EdgeMsgPhase.ReadingBody {
        // RFC 9114 Section 4.1: HTTP Message Framing - DATA requires prior HEADERS and precedes trailers.
        return emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_FRAME_UNEXPECTED);
    }
    let is_final_frame = end_flag == H3EdgeEndFlag.Fin && payload_len >= rem_avail;
    if !check_h3_tiny_data_budget(g_h3_edge_slots[slot_idx].value, payload_len, is_final_frame) {
        return emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_EXCESSIVE_LOAD);
    }
    st.frame_remaining = payload_len;
    st.stage = if payload_len > 0 { H3EdgeBidiStage.ReadDataPayload } else { H3EdgeBidiStage.ReadHeader };
    return true;
}

// Parses one HTTP/3 bidi frame header from buffered/new bytes and updates stream stage.
// Advances `pos` past consumed header bytes.
//
// Example:
//   data = "\x00\x05hello", pos = 0
//   returns: ok = true, stage = ReadDataPayload, frame_remaining = 5
fn parse_bidi_frame_header_step(
    slot_idx: i64,
    st_idx:   i64,
    data:     const u8[:],
    pos:      i64&,
    end_flag: H3EdgeEndFlag,
) -> bool {
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len && st_idx >= 0 && st_idx < g_h3_edge_streams.len else {
        return false;
    }
    let st .= g_h3_edge_streams[st_idx].value;
    var hdr = FrameHeader { .. };
    let rstate = read_varint_frame_hdr_step(st.hdr_buf, data, pos, hdr);
    if rstate == H3HdrReadState.Error {
        return emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_FRAME_ERROR);
    }
    if rstate == H3HdrReadState.NeedMore {
        return true;
    }
    if hdr.frame_type == rfc::H3_FRAME_PUSH_PROMISE || !rfc::is_allowed_on_request_stream(hdr.frame_type) {
        return emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_FRAME_UNEXPECTED);
    }
    if !update_h3_empty_streak(st.empty_streak, hdr.payload_len) {
        return emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_EXCESSIVE_LOAD);
    }
    if hdr.frame_type == rfc::H3_FRAME_DATA {
        let rem_avail = goose_core::sub_sat_i64(data.len, pos) as u64;
        return start_bidi_data_frame(slot_idx, st_idx, hdr.payload_len, rem_avail, end_flag);
    }
    if hdr.frame_type == rfc::H3_FRAME_HEADERS {
        return start_bidi_headers_frame(slot_idx, st_idx, hdr.payload_len, data, pos, end_flag);
    }
    st.frame_remaining = hdr.payload_len;
    st.stage = if hdr.payload_len > 0 { H3EdgeBidiStage.SkipUnknownPayload } else { H3EdgeBidiStage.ReadHeader };
    return true;
}

inline fn track_h3_body_bytes(st: H3EdgeStreamSlot&, take: i64) -> bool {
    guard take >= 0 else { return true; }
    let add_u = take as u64;
    if st.has_content_length {
        if st.body_bytes_received > st.expected_content_length
            || add_u > st.expected_content_length - st.body_bytes_received
        {
            return false;
        }
    }
    st.body_bytes_received += add_u;
    return true;
}

fn coalesce_h3_tail_data_chunk(slot_idx: i64, st_idx: i64, chunk: const u8[:]) -> i64, bool {
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len && st_idx >= 0 && st_idx < g_h3_edge_streams.len else {
        return 0, false;
    }
    let slot .= g_h3_edge_slots[slot_idx].value;
    let tail_ev_idx = slot.ev_fifo.tail as i64;
    guard tail_ev_idx >= 0 && tail_ev_idx < g_h3_edge_events.len && chunk.len > 0 else { return 0, true; }
    let tail_ev .= g_h3_edge_events[tail_ev_idx].value;
    let st .= g_h3_edge_streams[st_idx].value;
    let ch_idx = tail_ev.chunk_idx;
    guard tail_ev.kind == H3EdgeEventKind.RequestData
        && tail_ev.stream_id == st.stream_id
        && ch_idx >= 0
        && ch_idx < g_h3_edge_chunks.len else {
        return 0, true;
    }
    let tail_ch .= g_h3_edge_chunks[ch_idx].value;
    let free_space = tail_ch.buf.cap - tail_ch.buf.len;
    guard free_space > 0 else { return 0, true; }
    let take = min(free_space, chunk.len);
    guard take >= 0 && take <= chunk.len && track_h3_body_bytes(st, take) else {
        return -1, emit_h3_stream_reset(slot_idx, st_idx, rfc::H3_ERR_MESSAGE_ERROR);
    }
    guard tail_ch.buf.try_append(chunk[..take]) else {
        return 0, emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_INTERNAL);
    };
    return take, true;
}

fn emit_single_data_chunk(slot_idx: i64, st_idx: i64, chunk: const u8[:]) -> bool {
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len && st_idx >= 0 && st_idx < g_h3_edge_streams.len else {
        return false;
    }
    let slot .= g_h3_edge_slots[slot_idx].value;
    let st .= g_h3_edge_streams[st_idx].value;
    guard track_h3_body_bytes(st, chunk.len) else {
        return emit_h3_stream_reset(slot_idx, st_idx, rfc::H3_ERR_MESSAGE_ERROR);
    }
    guard slot.queued_data_chunks < H3_EDGE_MAX_QUEUED_CHUNKS_PER_SESSION else {
        return emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_EXCESSIVE_LOAD);
    }
    let c_idx = alloc_h3_chunk();
    guard c_idx >= 0 && c_idx < g_h3_edge_chunks.len else {
        return emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_EXCESSIVE_LOAD);
    }
    guard g_h3_edge_chunks[c_idx].value.buf.try_append(chunk) else {
        free_h3_chunk(c_idx);
        return emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_INTERNAL);
    };
    guard enqueue_h3_event(slot_idx, H3EdgeEventKind.RequestData, st.stream_id, -1, c_idx, false, 0) else {
        return emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_EXCESSIVE_LOAD);
    }
    return true;
}

fn step_data_payload_chunk(slot_idx: i64, st_idx: i64, payload: const u8[:], off: i64&) -> bool, bool {
    let cur = off;
    guard cur >= 0 && cur < payload.len else { return true, false; }
    let coalesced, ok_coal = coalesce_h3_tail_data_chunk(slot_idx, st_idx, payload[cur..]);
    guard ok_coal else { return true, false; }
    if coalesced < 0 { return true, true; }
    if coalesced > 0 {
        guard coalesced <= payload.len - cur else { return true, false; }
        off = cur + coalesced;
        return false, true;
    }
    let take = min((H3_EDGE_DATA_CHUNK_CAP as i64), payload.len - cur);
    let end_i = cur + take;
    guard take > 0 && end_i >= cur && end_i <= payload.len else { return true, false; }
    guard emit_single_data_chunk(slot_idx, st_idx, payload[cur..end_i]) else { return true, false; }
    off = end_i;
    return false, true;
}

fn stream_data_payload_chunks(slot_idx: i64, st_idx: i64, payload: const u8[:]) -> bool {
    var off: i64 = 0;
    for _ in payload.len {
        if off >= payload.len { break; }
        let stop, ok = step_data_payload_chunk(slot_idx, st_idx, payload, off);
        if stop { return ok; }
    }
    return true;
}

fn emit_bidi_fin_request_end(slot_idx: i64, st_idx: i64) -> bool {
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len && st_idx >= 0 && st_idx < g_h3_edge_streams.len else {
        return false;
    }
    let st .= g_h3_edge_streams[st_idx].value;
    var tr_idx: i64 = -1;
    if st.msg_phase == H3EdgeMsgPhase.ExpectEofAfterTrailers {
        tr_idx = st.deferred_trailers_idx;
        st.deferred_trailers_idx = -1;
    }
    if st.msg_phase == H3EdgeMsgPhase.ReadingBody || st.msg_phase == H3EdgeMsgPhase.ExpectEofAfterTrailers {
        guard enqueue_h3_event(slot_idx, H3EdgeEventKind.RequestEnd, st.stream_id, tr_idx, -1, true, 0) else {
            return emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_EXCESSIVE_LOAD);
        }
    }
    st.finished = true;
    return true;
}

fn handle_bidi_fin(slot_idx: i64, st_idx: i64) -> bool {
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len && st_idx >= 0 && st_idx < g_h3_edge_streams.len else {
        return false;
    }
    let slot .= g_h3_edge_slots[slot_idx].value;
    let st .= g_h3_edge_streams[st_idx].value;
    if st.errored { return true; }
    if st.blocked_on_qpack {
        st.blocked_has_fin = true;
        return true;
    }
    if st.hdr_buf.len > 0 || st.stage != H3EdgeBidiStage.ReadHeader {
        return emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_FRAME_ERROR);
    }
    if st.msg_phase == H3EdgeMsgPhase.ExpectHeaders {
        if !st.finished {
            return emit_h3_stream_reset(slot_idx, st_idx, rfc::H3_ERR_REQUEST_INCOMPLETE);
        }
        return !slot.conn_failed;
    }
    if st.has_content_length && st.body_bytes_received != st.expected_content_length {
        return emit_h3_stream_reset(slot_idx, st_idx, rfc::H3_ERR_MESSAGE_ERROR);
    }
    if !st.finished {
        return emit_bidi_fin_request_end(slot_idx, st_idx);
    }
    return true;
}

fn finish_bidi_headers_payload(
    slot_idx:  i64,
    st_idx:    i64,
    accum_idx: i64,
    next_pos:  i64,
    data:      const u8[:],
    end_flag:  H3EdgeEndFlag,
) -> bool {
    guard st_idx >= 0 && st_idx < g_h3_edge_streams.len &&
          accum_idx >= 0 && accum_idx < g_h3_edge_hdr_accums.len else {
        return false;
    }
    let st .= g_h3_edge_streams[st_idx].value;
    let role = if st.msg_phase == H3EdgeMsgPhase.ExpectHeaders {
        H3EdgeSectionRole.Request
    } else {
        H3EdgeSectionRole.Trailers
    };
    let at_end = if end_flag == H3EdgeEndFlag.Fin && next_pos == data.len {
        H3EdgeEndFlag.Fin
    } else {
        H3EdgeEndFlag.Open
    };
    let acc_buf .= g_h3_edge_hdr_accums[accum_idx].value.buf;
    let alen = acc_buf.len;
    guard alen >= 0 && alen <= acc_buf.cap else { return false; }
    let blocked, ok = decode_and_deliver_headers_section(slot_idx, st_idx, acc_buf[..alen], role, at_end);
    if !ok {
        free_h3_hdr_accum(accum_idx);
        st.hdr_accum_idx = -1;
        return false;
    }
    if blocked {
        guard next_pos >= 0 && next_pos <= data.len else { return false; }
        return enter_stream_blocked(slot_idx, st_idx, "", role, data[next_pos..], end_flag);
    }
    free_h3_hdr_accum(accum_idx);
    st.hdr_accum_idx = -1;
    return true;
}

// Appends split HEADERS payload bytes up to `frame_remaining` and decodes on completion.
// Advances `pos` past all consumed payload bytes.
//
// Example:
//   data = "rest_of_qpack...", pos = 0, frame_remaining = 14
//   returns: ok = true, pos = 14, frame_remaining = 0
fn step_bidi_headers_payload(
    slot_idx: i64,
    st_idx:   i64,
    data:     const u8[:],
    pos:      i64&,
    end_flag: H3EdgeEndFlag,
) -> bool {
    let cur = pos;
    guard st_idx >= 0 && st_idx < g_h3_edge_streams.len && cur >= 0 && cur <= data.len else {
        return false;
    }
    let st .= g_h3_edge_streams[st_idx].value;
    let accum_idx = st.hdr_accum_idx;
    guard accum_idx >= 0 && accum_idx < g_h3_edge_hdr_accums.len else {
        return emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_INTERNAL);
    }
    let avail = (data.len - cur) as u64;
    let take = min(st.frame_remaining, avail) as i64;
    let next_pos = cur + take;
    guard next_pos >= cur && next_pos <= data.len &&
          g_h3_edge_hdr_accums[accum_idx].value.buf.try_append(data[cur..next_pos]) else {
        return emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_EXCESSIVE_LOAD);
    };
    pos = next_pos;
    st.frame_remaining = goose_core::sub_sat_u64(st.frame_remaining, take as u64);
    if st.frame_remaining > 0 {
        return true;
    }
    st.stage = H3EdgeBidiStage.ReadHeader;
    return finish_bidi_headers_payload(slot_idx, st_idx, accum_idx, next_pos, data, end_flag);
}

// Consumes one chunk of DATA payload or unknown-frame bytes on a bidi stream.
// Advances `pos` past consumed bytes.
//
// Example:
//   stage = ReadDataPayload, frame_remaining = 5, data = "hello"
//   returns: ok = true, pos = 5, stage = ReadHeader
fn step_bidi_body_or_skip(slot_idx: i64, st_idx: i64, data: const u8[:], pos: i64&) -> bool {
    let cur = pos;
    guard st_idx >= 0 && st_idx < g_h3_edge_streams.len && cur >= 0 && cur <= data.len else {
        return false;
    }
    let st .= g_h3_edge_streams[st_idx].value;
    let avail = (data.len - cur) as u64;
    let take = min(st.frame_remaining, avail) as i64;
    let next_pos = cur + take;
    guard next_pos >= cur && next_pos <= data.len else { return false; }
    if st.stage == H3EdgeBidiStage.ReadDataPayload {
        guard stream_data_payload_chunks(slot_idx, st_idx, data[cur..next_pos]) else {
            return false;
        };
    }
    pos = next_pos;
    st.frame_remaining = goose_core::sub_sat_u64(st.frame_remaining, take as u64);
    if st.frame_remaining == 0 {
        st.stage = H3EdgeBidiStage.ReadHeader;
    }
    return true;
}

fn feed_blocked_bidi_bytes(
    slot_idx: i64,
    st_idx:   i64,
    data:     const u8[:],
    end_flag: H3EdgeEndFlag,
) -> bool {
    guard st_idx >= 0 && st_idx < g_h3_edge_streams.len else { return false; }
    let st .= g_h3_edge_streams[st_idx].value;
    if st.blocked_has_fin && data.len > 0 {
        return emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_FRAME_UNEXPECTED);
    }
    guard queue_stream_blocked_tail(st_idx, data, end_flag) else {
        return emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_EXCESSIVE_LOAD);
    };
    return true;
}

// Dispatches one step of the bidirectional stream parser based on `st.stage`.
// Advances `pos` past any consumed frame bytes.
//
// Example:
//   stage = ReadHeader, data = "\x00\x05hello", pos = 0
//   returns: ok = true, pos = 2, stage = ReadDataPayload
fn dispatch_bidi_frame_step(
    slot_idx: i64,
    st_idx:   i64,
    data:     const u8[:],
    pos:      i64&,
    end_flag: H3EdgeEndFlag,
) -> bool {
    guard st_idx >= 0 && st_idx < g_h3_edge_streams.len else { return false; }
    let st .= g_h3_edge_streams[st_idx].value;
    if st.stage == H3EdgeBidiStage.ReadHeader {
        return parse_bidi_frame_header_step(slot_idx, st_idx, data, pos, end_flag);
    }
    if st.stage == H3EdgeBidiStage.ReadHeadersPayload {
        return step_bidi_headers_payload(slot_idx, st_idx, data, pos, end_flag);
    }
    return step_bidi_body_or_skip(slot_idx, st_idx, data, pos);
}

fn feed_bidi_stream_bytes(
    slot_idx: i64,
    st_idx:   i64,
    data:     const u8[:],
    end_flag: H3EdgeEndFlag,
) -> bool {
    guard st_idx >= 0 && st_idx < g_h3_edge_streams.len else { return false; }
    let st .= g_h3_edge_streams[st_idx].value;
    if st.blocked_on_qpack {
        return feed_blocked_bidi_bytes(slot_idx, st_idx, data, end_flag);
    }
    var pos: i64 = 0;
    for _ in data.len {
        if pos >= data.len || st.errored || st.blocked_on_qpack { break; }
        guard dispatch_bidi_frame_step(slot_idx, st_idx, data, pos, end_flag) else { return false; };
    }
    if end_flag == H3EdgeEndFlag.Fin && !st.blocked_on_qpack {
        return handle_bidi_fin(slot_idx, st_idx);
    }
    return true;
}

fn find_chunk_chain_tail(chain_head: i64) -> i64 {
    var tail = chain_head;
    for _ in g_h3_edge_chunks.len {
        guard tail >= 0 && tail < g_h3_edge_chunks.len else { break; }
        let nxt = g_h3_edge_chunks[tail].value.next_chunk;
        if nxt < 0 { break; }
        tail = nxt;
    }
    return tail;
}

fn attach_blocked_chunk_chain(st_idx: i64, chain_head: i64, saved_fin: bool) {
    guard st_idx >= 0 && st_idx < g_h3_edge_streams.len else { return; }
    let st .= g_h3_edge_streams[st_idx].value;
    if chain_head >= 0 {
        let bt = st.blocked_tail;
        if bt < 0 || bt >= g_h3_edge_chunks.len {
            st.blocked_head = chain_head;
        } else {
            g_h3_edge_chunks[bt].value.next_chunk = chain_head;
        }
        st.blocked_tail = find_chunk_chain_tail(chain_head);
    }
    st.blocked_has_fin = saved_fin;
}

fn replay_blocked_header_section(
    slot_idx:  i64,
    st_idx:    i64,
    ch:        i64,
    saved_fin: bool,
) -> bool, bool {
    guard st_idx >= 0 && st_idx < g_h3_edge_streams.len else { return false, false; }
    let st .= g_h3_edge_streams[st_idx].value;
    let h_idx = st.hdr_accum_idx;
    if h_idx < 0 || h_idx >= g_h3_edge_hdr_accums.len {
        return false, true;
    }
    let role = if st.blocked_is_trailers { H3EdgeSectionRole.Trailers } else { H3EdgeSectionRole.Request };
    let at_end = if ch < 0 && saved_fin { H3EdgeEndFlag.Fin } else { H3EdgeEndFlag.Open };
    let acc_buf .= g_h3_edge_hdr_accums[h_idx].value.buf;
    let alen = acc_buf.len;
    guard alen >= 0 && alen <= acc_buf.cap else { return false, false; }
    let still_blocked, ok = decode_and_deliver_headers_section(
        slot_idx,
        st_idx,
        acc_buf[..alen],
        role,
        at_end,
    );
    if !ok {
        free_h3_hdr_accum(h_idx);
        st.hdr_accum_idx = -1;
        free_h3_chunk_chain(ch);
        return false, false;
    }
    if still_blocked {
        st.blocked_on_qpack = true;
        attach_blocked_chunk_chain(st_idx, ch, saved_fin);
        return true, true;
    }
    free_h3_hdr_accum(h_idx);
    st.hdr_accum_idx = -1;
    return false, true;
}

fn replay_blocked_chunk_step(slot_idx: i64, st_idx: i64, ch: i64, saved_fin: bool) -> i64, bool, bool {
    guard st_idx >= 0 && st_idx < g_h3_edge_streams.len && ch >= 0 && ch < g_h3_edge_chunks.len else {
        return -1, true, true;
    }
    let ch_slot .= g_h3_edge_chunks[ch].value;
    g_h3_edge_replay_scratch.clear();
    let _ = g_h3_edge_replay_scratch.try_append(ch_slot.buf[..]);
    let next_ch = ch_slot.next_chunk;
    free_h3_chunk(ch);
    let chunk_end = if next_ch < 0 && saved_fin { H3EdgeEndFlag.Fin } else { H3EdgeEndFlag.Open };
    guard feed_bidi_stream_bytes(slot_idx, st_idx, g_h3_edge_replay_scratch[..], chunk_end) else {
        free_h3_chunk_chain(next_ch);
        return -1, true, false;
    };
    guard st_idx >= 0 && st_idx < g_h3_edge_streams.len else { return -1, true, false; }
    if g_h3_edge_streams[st_idx].value.blocked_on_qpack {
        attach_blocked_chunk_chain(st_idx, next_ch, saved_fin);
        return -1, true, true;
    }
    return next_ch, false, true;
}

fn replay_unblocked_stream(slot_idx: i64, blocked_stream_id: u64) -> bool {
    let st_idx = find_h3_stream(slot_idx, blocked_stream_id);
    if st_idx < 0 || st_idx >= g_h3_edge_streams.len {
        return true;
    }
    let st .= g_h3_edge_streams[st_idx].value;
    if !st.blocked_on_qpack || st.errored {
        return true;
    }
    st.blocked_on_qpack = false;
    var ch = st.blocked_head;
    let saved_fin = st.blocked_has_fin;
    st.blocked_head = -1;
    st.blocked_tail = -1;
    st.blocked_bytes = 0;
    st.blocked_has_fin = false;

    let still_blocked, hdr_ok = replay_blocked_header_section(slot_idx, st_idx, ch, saved_fin);
    if !hdr_ok || still_blocked {
        return hdr_ok;
    }
    for _ in g_h3_edge_chunks.len {
        let next_ch, stop, ok = replay_blocked_chunk_step(slot_idx, st_idx, ch, saved_fin);
        if stop { return ok; }
        ch = next_ch;
    }
    return true;
}

// Identifies which QPACK unidirectional instruction stream `step_qpack_stream_instr` and
// `drain_qpack_stream_buf` are draining (RFC 9204 Sections 4.3 and 4.4).

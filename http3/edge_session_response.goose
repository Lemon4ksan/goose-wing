// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// ============================================================================
// HTTP/3 edge response header/trailer encoding and QPACK control helpers.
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
import .edge_session_streams;
import .edge_session_events;

namespace core = wing_core;
namespace h3_internal = wing_h3_internal;
namespace http = wing_http;
namespace rfc = wing_rfc;

inline fn max_h3_resp_section_size(slot: const H3EdgeSlot&) -> u64 {
    return if slot.peer_settings_received {
        slot.peer_settings.max_field_section_size
    } else {
        http::MAX_OVERFLOW_RAW_BYTES as u64
    };
}

// Per-header QPACK encoding mode used by `encode_edge_resp_header_entry` when serializing
// outbound HTTP/3 response headers in `http3/server_session.goose`. Defaults to `AllowDynamic`.
enum H3EdgeRespIndexMode {
    // Static table lookup or literal encoding only (no dynamic table insertion).
    StaticOnly,
    // Permit dynamic table lookup/insertion when `qpack_enc_table.capacity_bytes > 0`.
    AllowDynamic,
    // Sensitive header: emit literal with never-indexed N-bit set and Huffman disabled.
    NeverIndex,
}

fn encode_edge_resp_header_entry(
    slot:               H3EdgeSlot&,
    stream_id:          u64,
    base:               u64,
    name:               const u8[:],
    val:                const u8[:],
    field_section_size: u64&,
    out_qpack:          u8[>..]&,
    max_dyn_abs:        u64&,
    used_any_dyn:       bool&,
    mode:               H3EdgeRespIndexMode = H3EdgeRespIndexMode.AllowDynamic,
) -> bool {
    if name.len == 0 || name.len > 256 || name[0] == ':' {
        return false;
    }
    var lower_name: u8[..256] = [];
    name.to_lower_ascii(lower_name);
    if !validate_qpack_field_name(lower_name[..]) || !validate_qpack_field_val(val) {
        return false;
    }
    if lower_name[..] == "te" || h3_internal::is_forbidden_connection_header(lower_name[..], val) {
        return false;
    }
    let name_val_len = goose_core::add_sat_u64(lower_name.len as u64, val.len as u64);
    let line_cost = goose_core::add_sat_u64(name_val_len, H3_EDGE_FIELD_OVERHEAD);
    field_section_size = goose_core::add_sat_u64(field_section_size, line_cost);
    if field_section_size > max_h3_resp_section_size(slot) {
        return false;
    }
    if mode == H3EdgeRespIndexMode.NeverIndex {
        guard encode_qpack_field(out_qpack, lower_name[..], val, false, QpackIndexingPolicy.NeverIndex) else {
            return false;
        }
    } else if mode == H3EdgeRespIndexMode.AllowDynamic && slot.qpack_enc_table.capacity_bytes > 0 {
        let ub_idx = ensure_h3_uni_bufs(slot);
        guard ub_idx >= 0 && ub_idx < g_h3_edge_uni_bufs.len else { return false; }
        guard encode_qpack_field_dynamic(
            slot.qpack_enc_table, stream_id, base, lower_name[..], val,
            out_qpack, g_h3_edge_uni_bufs[ub_idx].value.qenc_tx_buf, max_dyn_abs, used_any_dyn, true,
        ) else { return false; }
    } else {
        guard encode_qpack_field(out_qpack, lower_name[..], val, true, QpackIndexingPolicy.Default) else {
            return false;
        }
    }
    return out_qpack.len <= http::MAX_OVERFLOW_RAW_BYTES;
}

fn encode_edge_resp_entries<B>(
    slot:               H3EdgeSlot&,
    stream_id:          u64,
    base:               u64,
    entries:            const http::HeaderEntry[:],
    raw:                const u8[:],
    spill_raw:          const u8[:],
    field_section_size: u64&,
    out_qpack:          B&,
    max_dyn_abs:        u64&,
    used_any_dyn:       bool&,
    allow_dynamic:      bool = true,
) -> bool {
    for &ent in entries {
        let name = http::resolve_entry_name_buf(raw, spill_raw, ent);
        let val = http::resolve_entry_value_buf(raw, spill_raw, ent);
        let mode = if http::is_sensitive(ent) {
            H3EdgeRespIndexMode.NeverIndex
        } else if allow_dynamic {
            H3EdgeRespIndexMode.AllowDynamic
        } else {
            H3EdgeRespIndexMode.StaticOnly
        };
        guard encode_edge_resp_header_entry(
            slot, stream_id, base, name, val, field_section_size, out_qpack,
            max_dyn_abs, used_any_dyn, mode,
        ) else { return false; };
    }
    return true;
}

// Defense(h3-connect-only-data): Marks the edge stream as a CONNECT tunnel after a 2xx response
// so later HEADERS frames fail H3_FRAME_UNEXPECTED (RFC 9114 §4.4).
fn mark_edge_connect_tunnel_open(slot_idx: i64, stream_id: u64, status_code: i32) {
    guard status_code >= 200 && status_code < 300 else { return; }
    let st_idx = find_h3_stream(slot_idx, stream_id);
    guard st_idx >= 0 && st_idx < g_h3_edge_streams.len else { return; }
    let st .= g_h3_edge_streams[st_idx].value;
    if st.is_connect {
        st.connect_tunnel_open = true;
    }
}

fn h3_edge_encode_resp_headers_body<B>(
    slot_idx:      i64,
    slot:          H3EdgeSlot&,
    status_code:   i32,
    headers:       const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    out_wire:      B&,
    stream_id:     u64,
    use_dyn:       bool,
) -> bool {
    var status_buf: u8[..8] = [];
    (status_code as u32).format_u32_dec(status_buf);
    g_h3_resp_fields_scratch.clear();
    g_h3_resp_qpack_scratch.clear();
    defer {
        zero_clear(g_h3_resp_fields_scratch);
        zero_clear(g_h3_resp_qpack_scratch);
    };
    let base = slot.qpack_enc_table.insert_count;
    var max_dyn_abs = 0 as u64;
    var used_any_dyn = false;
    if use_dyn {
        let ub_idx = ensure_h3_uni_bufs(slot);
        guard ub_idx >= 0 && ub_idx < g_h3_edge_uni_bufs.len else { return false; }
        guard encode_qpack_field_dynamic(
            slot.qpack_enc_table, stream_id, base, ":status", status_buf[..],
            g_h3_resp_fields_scratch, g_h3_edge_uni_bufs[ub_idx].value.qenc_tx_buf,
            max_dyn_abs, used_any_dyn, true,
        ) else { return false; }
    } else {
        guard encode_qpack_field(g_h3_resp_fields_scratch, ":status", status_buf[..], true) else {
            return false;
        }
    }
    var field_section_size = goose_core::add_sat_u64(H3_EDGE_STATUS_FIELD_OVERHEAD, status_buf.len as u64);
    guard field_section_size <= max_h3_resp_section_size(slot) else { return false; };
    guard encode_edge_resp_entries(
        slot, stream_id, base, headers.entries[..], headers.raw_buf[..], spill_raw,
        field_section_size, g_h3_resp_fields_scratch, max_dyn_abs, used_any_dyn, use_dyn,
    ) && encode_edge_resp_entries(
        slot, stream_id, base, spill_entries, headers.raw_buf[..], spill_raw,
        field_section_size, g_h3_resp_fields_scratch, max_dyn_abs, used_any_dyn, use_dyn,
    ) else { return false; };
    guard prepend_qpack_section_prefix(
        slot.qpack_enc_table, stream_id, base, max_dyn_abs, used_any_dyn, g_h3_resp_qpack_scratch,
    ) && g_h3_resp_qpack_scratch.try_append(g_h3_resp_fields_scratch[..]) else {
        return false;
    }
    guard encode_headers_frame(out_wire, g_h3_resp_qpack_scratch[..]) else { return false; };
    mark_edge_connect_tunnel_open(slot_idx, stream_id, status_code);
    return true;
}

fn h3_edge_encode_resp_headers_dyn_snap<B>(
    slot_idx:      i64,
    slot:          H3EdgeSlot&,
    status_code:   i32,
    headers:       const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    out_wire:      B&,
    stream_id:     u64,
) -> bool {
    let saved_len = out_wire.len;
    let ub_pre = core::nest_lookup(g_h3_edge_uni_bufs[..], slot.uni_bufs_h);
    let saved_enc_len = if ub_pre >= 0 && ub_pre < g_h3_edge_uni_bufs.len {
        g_h3_edge_uni_bufs[ub_pre].value.qenc_tx_buf.len
    } else {
        0
    };
    let saved_tbl = slot.qpack_enc_table;
    if h3_edge_encode_resp_headers_body(
        slot_idx, slot, status_code, headers, spill_entries, spill_raw, out_wire, stream_id, true,
    ) {
        return true;
    }
    out_wire.resize(saved_len);
    let ub_rb = core::nest_lookup(g_h3_edge_uni_bufs[..], slot.uni_bufs_h);
    if ub_rb >= 0 && ub_rb < g_h3_edge_uni_bufs.len {
        g_h3_edge_uni_bufs[ub_rb].value.qenc_tx_buf.resize(saved_enc_len);
    }
    slot.qpack_enc_table = saved_tbl;
    return false;
}

fn h3_edge_encode_response_headers_slices<B>(
    sess:          H3EdgeSession&,
    status_code:   i32,
    headers:       const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    out_wire:      B&,
    stream_id:     u64  = 0,
    allow_dynamic: bool = true,
) -> bool {
    let slot_idx, ok = resolve_h3_edge_slot(sess);
    guard ok && slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return false; };
    let slot .= g_h3_edge_slots[slot_idx].value;
    // RFC 9114 Section 4.3.2: Response Pseudo-Header Fields - Reject status outside 100..599 and forbid 101.
    if slot.conn_failed || status_code < H3_EDGE_STATUS_MIN || status_code > H3_EDGE_STATUS_MAX
        || status_code == rfc::STATUS_SWITCHING_PROTOCOLS
    {
        return false;
    }
    if allow_dynamic && slot.qpack_enc_table.capacity_bytes > 0 {
        return h3_edge_encode_resp_headers_dyn_snap(
            slot_idx, slot, status_code, headers, spill_entries, spill_raw, out_wire, stream_id,
        );
    }
    let saved_len = out_wire.len;
    if h3_edge_encode_resp_headers_body(
        slot_idx, slot, status_code, headers, spill_entries, spill_raw, out_wire, stream_id, false,
    ) {
        return true;
    }
    out_wire.resize(saved_len);
    return false;
}

// Encodes an HTTP/3 response HEADERS frame using static/literal QPACK (safe for any stream ID).
fn h3_edge_encode_response_headers(
    sess:        H3EdgeSession&,
    status_code: i32,
    headers:     const http::HeaderMap&,
    out_wire:    u8[>..]&,
) -> bool {
    return h3_edge_encode_response_headers_slices(
        sess, status_code, headers, headers.entries[..0], "", out_wire, 0, false,
    );
}

// Encodes an HTTP/3 response HEADERS frame bound to explicit `stream_id` (allowing QPACK dynamic indexing).
fn h3_edge_encode_response_headers(
    sess:        H3EdgeSession&,
    status_code: i32,
    headers:     const http::HeaderMap&,
    out_wire:    u8[>..]&,
    stream_id:   u64,
) -> bool {
    return h3_edge_encode_response_headers_slices(
        sess, status_code, headers, headers.entries[..0], "", out_wire, stream_id, true,
    );
}

// Writes a response HEADERS frame into the caller-owned slice `out`; returns bytes written (0 on failure).
fn h3_edge_encode_response_headers_into(
    sess:        H3EdgeSession&,
    status_code: i32,
    headers:     const http::HeaderMap&,
    out_wire:    u8[:],
) -> i64 {
    var sink = core::new_slice_sink(out_wire);
    guard h3_edge_encode_response_headers_slices(
        sess, status_code, headers, headers.entries[..0], "", sink, 0, false,
    ) else { return 0; }
    return sink.len;
}

// Writes a stream-bound response HEADERS frame into `out`; returns bytes written (0 on failure).
fn h3_edge_encode_response_headers_into(
    sess:        H3EdgeSession&,
    status_code: i32,
    headers:     const http::HeaderMap&,
    out_wire:    u8[:],
    stream_id:   u64,
) -> i64 {
    var sink = core::new_slice_sink(out_wire);
    guard h3_edge_encode_response_headers_slices(
        sess, status_code, headers, headers.entries[..0], "", sink, stream_id, true,
    ) else { return 0; }
    return sink.len;
}

// Encodes an HTTP/3 response HEADERS frame supporting up to 64 KiB `OverflowArena` headers (static/literal).
fn h3_edge_encode_response_headers_spill(
    sess:        H3EdgeSession&,
    status_code: i32,
    headers:     const http::HeaderMap&,
    arena:       const http::OverflowArena&,
    out_wire:    u8[>..]&,
) -> bool {
    return h3_edge_encode_response_headers_slices(
        sess, status_code, headers, arena.spill_entries[..], arena.spill_raw[..], out_wire, 0, false,
    );
}

// Writes a response HEADERS frame with overflow-arena headers into `out`; returns bytes written (0 on failure).
fn h3_edge_encode_response_headers_spill_into(
    sess:        H3EdgeSession&,
    status_code: i32,
    headers:     const http::HeaderMap&,
    arena:       const http::OverflowArena&,
    out_wire:    u8[:],
) -> i64 {
    var sink = core::new_slice_sink(out_wire);
    guard h3_edge_encode_response_headers_slices(
        sess, status_code, headers, arena.spill_entries[..], arena.spill_raw[..], sink, 0, false,
    ) else { return 0; }
    return sink.len;
}

// Encodes an HTTP/3 response HEADERS frame supporting up to 64 KiB `OverflowArena` headers on explicit `stream_id`.
fn h3_edge_encode_response_headers_spill(
    sess:        H3EdgeSession&,
    status_code: i32,
    headers:     const http::HeaderMap&,
    arena:       const http::OverflowArena&,
    out_wire:    u8[>..]&,
    stream_id:   u64,
) -> bool {
    return h3_edge_encode_response_headers_slices(
        sess, status_code, headers, arena.spill_entries[..], arena.spill_raw[..], out_wire, stream_id, true,
    );
}

// Writes a stream-bound response HEADERS frame with overflow-arena headers into `out`.
fn h3_edge_encode_response_headers_spill_into(
    sess:        H3EdgeSession&,
    status_code: i32,
    headers:     const http::HeaderMap&,
    arena:       const http::OverflowArena&,
    out_wire:    u8[:],
    stream_id:   u64,
) -> i64 {
    var sink = core::new_slice_sink(out_wire);
    guard h3_edge_encode_response_headers_slices(
        sess, status_code, headers, arena.spill_entries[..], arena.spill_raw[..], sink, stream_id, true,
    ) else { return 0; }
    return sink.len;
}

inline fn maybe_activate_edge_qpack_enc(slot: H3EdgeSlot&) {
    guard slot.allow_dynamic_qpack_enc
        && slot.peer_settings_received
        && !slot.qpack_enc_activated
        && slot.peer_settings.qpack_max_table_capacity > 0 else {
        return;
    }
    let peer_max = slot.peer_settings.qpack_max_table_capacity;
    let eff_cap = min(peer_max, H3_EDGE_QPACK_DEFAULT_CAP);
    guard eff_cap > 0 else { return; }
    // RFC 9204 Section 4.5.1.1: RIC FullRange uses the decoder's advertised max capacity,
    // even when the encoder selects a smaller dynamic table capacity.
    slot.qpack_enc_table.max_capacity_bytes = peer_max;
    let ub_idx = ensure_h3_uni_bufs(slot);
    guard ub_idx >= 0 && ub_idx < g_h3_edge_uni_bufs.len else { return; }
    if encode_qpack_set_capacity(
        slot.qpack_enc_table, eff_cap, g_h3_edge_uni_bufs[ub_idx].value.qenc_tx_buf,
    ) {
        slot.qpack_enc_activated = true;
    }
}

// Configures local HTTP/3 settings (e.g., QPACK capacity, Extended CONNECT, H3 Datagram, WebTransport).
fn h3_edge_set_local_settings(sess: H3EdgeSession&, settings: const rfc::H3Settings&) -> bool {
    let slot_idx, ok = resolve_h3_edge_slot(sess);
    guard ok && slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return false; }
    guard settings.enable_connect_protocol <= 1
        && settings.h3_datagram <= 1
        && settings.enable_webtransport <= 1 else {
        return false;
    }
    let slot .= g_h3_edge_slots[slot_idx].value;
    slot.local_settings = settings;
    slot.qpack_dec_table.max_capacity_bytes = settings.qpack_max_table_capacity;
    slot.qpack_dec_table.max_blocked = min(settings.qpack_blocked_streams, 0xFFFFFFFF) as u32;
    slot.allow_dynamic_qpack_enc = settings.qpack_max_table_capacity > 0;
    maybe_activate_edge_qpack_enc(slot);
    return true;
}

// Encodes server HTTP/3 unidirectional stream preambles (`Control` + `SETTINGS`, `QPACK Encoder`, `QPACK Decoder`).
fn h3_edge_encode_uni_preambles(
    sess:     const H3EdgeSession&,
    out_ctrl: u8[>..]&,
    out_qenc: u8[>..]&,
    out_qdec: u8[>..]&,
) -> bool {
    let slot_idx, ok = resolve_h3_edge_slot(sess);
    guard ok && slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return false; }
    let slot .= g_h3_edge_slots[slot_idx].value;
    var c_buf: u8[..256] = [];
    var e_buf: u8[..16]  = [];
    var d_buf: u8[..16]  = [];
    guard encode_h3_preambles_with_settings(slot.local_settings, c_buf, e_buf, d_buf) else { return false; }
    out_ctrl.append(c_buf[..]);
    out_qenc.append(e_buf[..]);
    out_qdec.append(d_buf[..]);
    return true;
}

// Writes server HTTP/3 unidirectional stream preambles into caller-owned slices.
// Returns `(control_len, qpack_encoder_len, qpack_decoder_len, ok)`.
fn h3_edge_encode_uni_preambles_into(
    sess:     const H3EdgeSession&,
    out_ctrl: u8[:],
    out_qenc: u8[:],
    out_qdec: u8[:],
) -> i64, i64, i64, bool {
    let slot_idx, ok = resolve_h3_edge_slot(sess);
    guard ok && slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return 0, 0, 0, false; }
    let slot .= g_h3_edge_slots[slot_idx].value;
    var c_sink = core::new_slice_sink(out_ctrl);
    var e_sink = core::new_slice_sink(out_qenc);
    var d_sink = core::new_slice_sink(out_qdec);
    let written = encode_h3_preambles_with_settings(slot.local_settings, c_sink, e_sink, d_sink);
    return c_sink.len, e_sink.len, d_sink.len, written;
}

// Encodes an HTTP/3 response trailers HEADERS frame on `sess`, validating RFC 9114 §4.1 rules.
fn h3_edge_encode_response_trailers_impl(
    sess:          H3EdgeSession&,
    trailers:      const http::HeaderMap&,
    out_wire:      u8[>..]&,
    stream_id:     u64,
    allow_dynamic: bool,
) -> bool {
    let slot_idx, ok = resolve_h3_edge_slot(sess);
    guard ok && slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return false; }
    let slot .= g_h3_edge_slots[slot_idx].value;
    guard !slot.conn_failed else { return false; }
    for &ent in trailers.entries {
        let name = http::entry_name(trailers, ent);
        guard !name.eq_ascii_fold("content-length")
            && !name.eq_ascii_fold("host")
            && !name.eq_ascii_fold("trailer")
            && !rfc::is_connection_specific_header(name)
            && !rfc::is_disallowed_trailer_field(name) else {
            return false;
        }
    }
    let saved_len = out_wire.len;
    let ub_pre = core::nest_lookup(g_h3_edge_uni_bufs[..], slot.uni_bufs_h);
    let saved_enc_len = if ub_pre >= 0 && ub_pre < g_h3_edge_uni_bufs.len {
        g_h3_edge_uni_bufs[ub_pre].value.qenc_tx_buf.len
    } else {
        0
    };
    let saved_tbl = slot.qpack_enc_table;
    var committed = false;
    defer if !committed {
        out_wire.resize(saved_len);
        let ub_rb = core::nest_lookup(g_h3_edge_uni_bufs[..], slot.uni_bufs_h);
        if ub_rb >= 0 && ub_rb < g_h3_edge_uni_bufs.len {
            g_h3_edge_uni_bufs[ub_rb].value.qenc_tx_buf.resize(saved_enc_len);
        }
        slot.qpack_enc_table = saved_tbl;
    };
    g_h3_resp_fields_scratch.clear();
    g_h3_resp_qpack_scratch.clear();
    defer {
        zero_clear(g_h3_resp_fields_scratch);
        zero_clear(g_h3_resp_qpack_scratch);
    };
    let base = slot.qpack_enc_table.insert_count;
    var max_dyn_abs = 0 as u64;
    var used_any_dyn = false;
    var field_section_size = 0 as u64;
    guard encode_edge_resp_entries(
        slot, stream_id, base, trailers.entries[..], trailers.raw_buf[..], "",
        field_section_size, g_h3_resp_fields_scratch, max_dyn_abs, used_any_dyn, allow_dynamic,
    ) else { return false; }
    guard prepend_qpack_section_prefix(
        slot.qpack_enc_table, stream_id, base, max_dyn_abs, used_any_dyn, g_h3_resp_qpack_scratch,
    ) && g_h3_resp_qpack_scratch.try_append(g_h3_resp_fields_scratch[..]) else {
        return false;
    }
    guard encode_headers_frame(out_wire, g_h3_resp_qpack_scratch[..]) else { return false; }
    committed = true;
    return true;
}

fn h3_edge_encode_response_trailers(
    sess:     H3EdgeSession&,
    trailers: const http::HeaderMap&,
    out_wire: u8[>..]&,
) -> bool {
    return h3_edge_encode_response_trailers_impl(sess, trailers, out_wire, 0, false);
}

fn h3_edge_encode_response_trailers(
    sess:      H3EdgeSession&,
    trailers:  const http::HeaderMap&,
    out_wire:  u8[>..]&,
    stream_id: u64,
) -> bool {
    return h3_edge_encode_response_trailers_impl(sess, trailers, out_wire, stream_id, true);
}

inline fn flush_pending_edge_qdec_tx(slot: H3EdgeSlot&) {
    guard slot.pending_qpack_cancels.len > 0 || slot.pending_qpack_acks.len > 0 else { return; }
    let ub_idx = ensure_h3_uni_bufs(slot);
    guard ub_idx >= 0 && ub_idx < g_h3_edge_uni_bufs.len else { return; }
    let qdec .= g_h3_edge_uni_bufs[ub_idx].value.qdec_tx_buf;
    while slot.pending_qpack_cancels.len > 0 {
        guard encode_qpack_stream_cancel(qdec, slot.pending_qpack_cancels[0]) else { break; }
        let n = slot.pending_qpack_cancels.len;
        for i in 1..n {
            let w = i - 1;
            guard w >= 0 && i < slot.pending_qpack_cancels.len else { break; }
            slot.pending_qpack_cancels[w] = slot.pending_qpack_cancels[i];
        }
        slot.pending_qpack_cancels.resize(n - 1);
    }
    while slot.pending_qpack_acks.len > 0 && slot.pending_qpack_ack_rics.len == slot.pending_qpack_acks.len {
        let sid = slot.pending_qpack_acks[0];
        let ric = slot.pending_qpack_ack_rics[0];
        guard encode_qpack_section_ack(qdec, sid) else { break; }
        if ric > slot.qpack_dec_acked_count {
            slot.qpack_dec_acked_count = ric;
        }
        let n = slot.pending_qpack_acks.len;
        for i in 1..n {
            let w = i - 1;
            guard w >= 0 && i < slot.pending_qpack_acks.len && i < slot.pending_qpack_ack_rics.len else { break; }
            slot.pending_qpack_acks[w] = slot.pending_qpack_acks[i];
            slot.pending_qpack_ack_rics[w] = slot.pending_qpack_ack_rics[i];
        }
        slot.pending_qpack_acks.resize(n - 1);
        slot.pending_qpack_ack_rics.resize(n - 1);
    }
}

inline fn consume_qpack_tx_prefix<B>(buf: B&, n_bytes: i64) -> bool {
    guard n_bytes >= 0 && n_bytes <= buf.len else { return false; }
    if n_bytes == 0 { return true; }
    let rem = buf.len - n_bytes;
    for i in rem {
        let src_i = i + n_bytes;
        guard i >= 0 && i < buf.len && src_i >= 0 && src_i < buf.len else { return false; }
        let b = buf[src_i];
        buf[i] = b;
    }
    guard rem >= 0 && rem <= buf.len else { return false; }
    core::secure_zeroize_slice(buf[rem..]);
    buf.resize(rem);
    return true;
}

// Peeks queued outbound QPACK Decoder Stream instructions from `sess` into `out` without clearing them.
fn h3_edge_peek_qpack_decoder(sess: H3EdgeSession&, out: u8[>..]&) -> i64 {
    let slot_idx, ok = resolve_h3_edge_slot(sess);
    guard ok && slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return 0; }
    let slot .= g_h3_edge_slots[slot_idx].value;
    flush_pending_edge_qdec_tx(slot);
    let ub_idx = core::nest_lookup(g_h3_edge_uni_bufs[..], slot.uni_bufs_h);
    guard ub_idx >= 0 && ub_idx < g_h3_edge_uni_bufs.len else { return 0; }
    let buf .= g_h3_edge_uni_bufs[ub_idx].value.qdec_tx_buf;
    let n = buf.len;
    if n > 0 { out.append(buf[..]); }
    return n;
}

// Consumes `n_bytes` accepted from `qdec_tx_buf` and flushes any pending deferred instructions.
fn h3_edge_consume_qpack_decoder(sess: H3EdgeSession&, n_bytes: i64) -> bool {
    let slot_idx, ok = resolve_h3_edge_slot(sess);
    guard ok && slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return false; }
    let slot .= g_h3_edge_slots[slot_idx].value;
    let ub_idx = core::nest_lookup(g_h3_edge_uni_bufs[..], slot.uni_bufs_h);
    guard ub_idx >= 0 && ub_idx < g_h3_edge_uni_bufs.len else { return n_bytes == 0; }
    guard consume_qpack_tx_prefix(g_h3_edge_uni_bufs[ub_idx].value.qdec_tx_buf, n_bytes) else {
        return false;
    }
    flush_pending_edge_qdec_tx(slot);
    return true;
}

// Peeks queued outbound QPACK Encoder Stream instructions from `sess` into `out` without clearing them.
fn h3_edge_peek_qpack_encoder(sess: H3EdgeSession&, out: u8[>..]&) -> i64 {
    let slot_idx, ok = resolve_h3_edge_slot(sess);
    guard ok && slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return 0; }
    let slot .= g_h3_edge_slots[slot_idx].value;
    if !slot.allow_dynamic_qpack_enc {
        slot.allow_dynamic_qpack_enc = true;
        maybe_activate_edge_qpack_enc(slot);
    }
    let ub_idx = core::nest_lookup(g_h3_edge_uni_bufs[..], slot.uni_bufs_h);
    guard ub_idx >= 0 && ub_idx < g_h3_edge_uni_bufs.len else { return 0; }
    let buf .= g_h3_edge_uni_bufs[ub_idx].value.qenc_tx_buf;
    let n = buf.len;
    if n > 0 { out.append(buf[..]); }
    return n;
}

// Consumes `n_bytes` accepted from `qenc_tx_buf`.
fn h3_edge_consume_qpack_encoder(sess: H3EdgeSession&, n_bytes: i64) -> bool {
    let slot_idx, ok = resolve_h3_edge_slot(sess);
    guard ok && slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return false; }
    let ub_idx = core::nest_lookup(g_h3_edge_uni_bufs[..], g_h3_edge_slots[slot_idx].value.uni_bufs_h);
    guard ub_idx >= 0 && ub_idx < g_h3_edge_uni_bufs.len else { return n_bytes == 0; }
    return consume_qpack_tx_prefix(g_h3_edge_uni_bufs[ub_idx].value.qenc_tx_buf, n_bytes);
}

// Drains queued outbound QPACK Decoder Stream instructions from `sess` into `out`.
fn h3_edge_drain_qpack_decoder(sess: H3EdgeSession&, out: u8[>..]&) -> i64 {
    let slot_idx, ok = resolve_h3_edge_slot(sess);
    guard ok && slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return 0; }
    let slot .= g_h3_edge_slots[slot_idx].value;
    flush_pending_edge_qdec_tx(slot);
    let ub_idx = core::nest_lookup(g_h3_edge_uni_bufs[..], slot.uni_bufs_h);
    guard ub_idx >= 0 && ub_idx < g_h3_edge_uni_bufs.len else { return 0; }
    let buf .= g_h3_edge_uni_bufs[ub_idx].value.qdec_tx_buf;
    let n = buf.len;
    if n > 0 {
        out.append(buf[..]);
        core::secure_zeroize_slice(buf[..]);
        buf.clear();
        flush_pending_edge_qdec_tx(slot);
    }
    return n;
}

// Drains queued outbound QPACK Encoder Stream instructions from `sess` into `out`.
fn h3_edge_drain_qpack_encoder(sess: H3EdgeSession&, out: u8[>..]&) -> i64 {
    let slot_idx, ok = resolve_h3_edge_slot(sess);
    guard ok && slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return 0; }
    let slot .= g_h3_edge_slots[slot_idx].value;
    if !slot.allow_dynamic_qpack_enc {
        slot.allow_dynamic_qpack_enc = true;
        maybe_activate_edge_qpack_enc(slot);
    }
    let ub_idx = core::nest_lookup(g_h3_edge_uni_bufs[..], slot.uni_bufs_h);
    guard ub_idx >= 0 && ub_idx < g_h3_edge_uni_bufs.len else { return 0; }
    let buf .= g_h3_edge_uni_bufs[ub_idx].value.qenc_tx_buf;
    let n = buf.len;
    if n > 0 {
        out.append(buf[..]);
        core::secure_zeroize_slice(buf[..]);
        buf.clear();
    }
    return n;
}

// Encodes an HTTP/3 DATA frame of arbitrary length (including > 4 KiB payloads).
fn h3_edge_encode_data_frame(data: const u8[:], out_wire: u8[>..]&) -> bool {
    guard (data.len as u64) <= rfc::QUIC_VARINT_MAX else { return false; }
    let saved_len = out_wire.len;
    var committed = false;
    defer if !committed { out_wire.resize(saved_len); };
    guard encode_data_frame(out_wire, data) else { return false; };
    committed = true;
    return true;
}

// Writes a DATA frame header for `payload_len` into `out`; returns bytes written and success.
fn h3_edge_encode_data_frame_header(payload_len: u64, out: u8[:]) -> i64, bool {
    guard payload_len <= rfc::QUIC_VARINT_MAX else { return 0, false; }
    let n = encode_frame_header_into(out, rfc::H3_FRAME_DATA, payload_len);
    return n, n > 0;
}

// Drains queued outbound QPACK Decoder Stream instructions into the caller-owned slice `out`.
// Leaves queued bytes intact when `out` is too small.
fn h3_edge_drain_qpack_decoder_into(sess: H3EdgeSession&, out: u8[:]) -> i64 {
    let slot_idx, ok = resolve_h3_edge_slot(sess);
    guard ok && slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return 0; }
    let slot .= g_h3_edge_slots[slot_idx].value;
    flush_pending_edge_qdec_tx(slot);
    let ub_idx = core::nest_lookup(g_h3_edge_uni_bufs[..], slot.uni_bufs_h);
    guard ub_idx >= 0 && ub_idx < g_h3_edge_uni_bufs.len else { return 0; }
    let buf .= g_h3_edge_uni_bufs[ub_idx].value.qdec_tx_buf;
    let n = buf.len;
    guard n > 0 && n <= out.len else { return 0; }
    for i in n {
        out[i] = buf[i];
    }
    core::secure_zeroize_slice(buf[..]);
    buf.clear();
    flush_pending_edge_qdec_tx(slot);
    return n;
}

// Writes a complete DATA frame into the caller-owned slice `out`; returns bytes written (0 on failure).
fn h3_edge_encode_data_frame_into(data: const u8[:], out_wire: u8[:]) -> i64 {
    guard (data.len as u64) <= rfc::QUIC_VARINT_MAX else { return 0; }
    var sink = core::new_slice_sink(out_wire);
    guard encode_data_frame(sink, data) else { return 0; }
    return sink.len;
}

// Encodes a server-to-client HTTP/3 GOAWAY frame for `last_stream_id`.
// RFC 9114 Section 5.2: Connection Shutdown - Server GOAWAY carries a client-initiated bidi stream ID.
fn h3_edge_encode_goaway(last_stream_id: u64, out_wire: u8[..32]&) -> bool {
    if (last_stream_id & rfc::QUIC_STREAM_TYPE_MASK) != rfc::QUIC_CLIENT_BIDI_TYPE ||
       last_stream_id > rfc::QUIC_VARINT_MAX {
        return false;
    }
    let saved_len = out_wire.len;
    var committed = false;
    defer if !committed { out_wire.resize(saved_len); };
    guard encode_goaway_frame(out_wire, last_stream_id) else { return false; };
    committed = true;
    return true;
}

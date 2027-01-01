// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Pooled HTTP/3 over QUIC v1/v2 + TLS 1.3 client engine backed by `quic::QuicEndpoint`.
// ============================================================================
// Pooled HTTP/3 QUIC Engine (client/session/h3_quic_internal.goose, RFC 9114)
// ----------------------------------------------------------------------------
//   h3_begin_pooled_or_race -> H3PooledEndpointSlot (quic::QuicEndpoint)
//     -> h3_ep_drive_handshake_until -> h3_ep_send_request_stream
//     -> h3_ep_step_io / h3_ep_flush_tx -> h3_ep_exchange_on_slot
//     -> h3_ep_close_slot / close_session_h3_endpoints
//
// Usage:
//   client_internal::close_session_h3_endpoints(session);
// ============================================================================
namespace wing_client_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import rfc.http;
import rfc.h3_quic;
import rfc.tls;
import http.response;
import http.headers;
import http.altsvc;
import net.tcp;
import net.udp;
import tls.types;
import tls.x509;
import tls.backend;
import tls.quic_handshake;
import quic.bbr;
import quic.stream;
import quic.connection;
import quic.packet_internal;
import quic.endpoint;
import http3.framing;
import http3.connection;
import client.client;
import .hop_context_internal;
import .tls_hop_internal;
import .stage_bricks_internal;
import .h3_internal;

namespace client = wing_client;
namespace core = wing_core;
namespace http = wing_http;
namespace http3 = wing_http3;
namespace net = wing_net;
namespace quic = wing_quic;
namespace quic_internal = wing_quic_internal;
namespace rfc = wing_rfc;
namespace tls = wing_tls;

const H3_QUIC_DEFAULT_MAX_BODY: i64 = 16777216;
const H3_QUIC_INITIAL_WINDOW:   u64 = 1048576;
const H3_QUIC_PTO_SLICE_MS:     i32 = 150;
const H3_QUIC_DATA_SLICE_CAP:   i64 = 2048;
const H3_QUIC_POOL_CAP:         i64 = 16;

struct H3QuicUniRx {
    stream_id:     u64                  = 0,
    next_deliver:  u64                  = 0,
    contig:        u64                  = 0,
    final_size:    u64                  = 0,
    fin:           bool                 = false,
    delivered_fin: bool                 = false,
    intervals:     quic::Interval[..16] = [],
    buf:           u8[..2048]           = [],
}

struct H3QuicBidiRx {
    stream_id:     u64                  = 0,
    next_deliver:  u64                  = 0,
    contig:        u64                  = 0,
    final_size:    u64                  = 0,
    fin:           bool                 = false,
    delivered_fin: bool                 = false,
    data_rem:      u64                  = 0,
    in_data_frame: bool                 = false,
    intervals:     quic::Interval[..32] = [],
}

struct H3QuicHopState {
    fd:                 i64                  = -1,
    ep:                 i64                  = -1,
    dst_ip:             u8[..128]            = [],
    dst_port:           u16                  = 0,
    expected_addr:      url::IpAddr          = url::IpAddr { .. },
    conn:               quic::QuicConnection = quic::QuicConnection { .. },
    tls_cli:            tls::QuicTlsClient   = tls::QuicTlsClient { .. },
    h3_conn:            http3::Connection    = http3::Connection { .. },
    req_sid:            u64                  = 0,
    next_init_pn:       u64                  = 0,
    next_hs_pn:         u64                  = 0,
    next_app_pn:        u64                  = 0,
    init_crypto_off:    u64                  = 0,
    hs_crypto_off:      u64                  = 0,
    hs_ack_needed:      bool                 = false,
    app_ack_needed:     bool                 = false,
    tls_established:    bool                 = false,
    client_dcid_locked: bool                 = false,
    peer_closed:        bool                 = false,
    protocol_error:     bool                 = false,
    max_body_cap:       i64                  = H3_QUIC_DEFAULT_MAX_BODY,
    rx_data_window:     u64                  = H3_QUIC_INITIAL_WINDOW,
    rx_stream_window:   u64                  = H3_QUIC_INITIAL_WINDOW,
    rx_data_consumed:   u64                  = 0,
    last_init_pkt:      u8[..1500]           = [],
    last_hs_pkt:        u8[..1500]           = [],
    uni_rx:             H3QuicUniRx[..6]     = [],
    bidi_rx:            H3QuicBidiRx         = H3QuicBidiRx { .. },
}

struct H3PooledEndpointSlot {
    established:                bool               = false,
    preambles_sent:             bool               = false,
    session_tag:                u64                = 0,
    policy_hash:                u64                = 0,
    isolation_hash:             u64                = 0,
    origin_key:                 u8[..280]          = [],
    peer_ip:                    u8[..128]          = [],
    peer_port:                  u16                = 0,
    expected_addr:              url::IpAddr        = url::IpAddr { .. },
    fd:                         i64                = -1,
    ep_poll:                    i64                = -1,
    qep:                        quic::QuicEndpoint = quic::QuicEndpoint { .. },
    conn_id:                    u64                = 0,
    h3_conn:                    http3::Connection  = http3::Connection { .. },
    ctrl_sid:                   u64                = 0,
    qenc_sid:                   u64                = 0,
    qdec_sid:                   u64                = 0,
    last_used_ns:               i64                = 0,
    in_use:                     i32                = 0,
    local_max_dgram_frame_size: u64                = 0,
}

var g_h3_ep_pool: core::NestSlot<H3PooledEndpointSlot>[>..] = [];
var g_h3_ep_fs:   core::NestFreeState                       = core::NestFreeState { .. };

inline fn is_live_h3_ep_slot(slot_idx: i64, expected_gen: u64) -> bool {
    return core::nest_lookup(
        g_h3_ep_pool[..],
        core::NestHandle { slot_idx: slot_idx, generation: expected_gen },
    ) >= 0;
}

fn remove_interval_at<I>(intervals: I&, pos: i64) {
    guard pos >= 0 && pos < intervals.len else { return; }
    let last = intervals.len - 1;
    var j = pos;
    while j < last {
        let nxt = j + 1;
        guard j >= 0 && nxt > j && nxt < intervals.len else { break; }
        intervals[j] = intervals[nxt];
        j = nxt;
    }
    intervals.resize(last);
}

fn h3_quic_merge_interval<I>(intervals: I&, start: u64, end: u64, contig: u64&) -> bool {
    guard end > start else { return true; }
    var cur_s = start;
    var cur_e = end;
    var pos: i64 = 0;
    loop {
        guard pos >= 0 && pos < intervals.len else { break; }
        let it = intervals[pos];
        if cur_e < it.start {
            guard intervals.len < intervals.cap else { return false; }
            intervals.insert_at(pos, quic::Interval { start: cur_s, end: cur_e });
            break;
        }
        if cur_s > it.end {
            pos += 1;
            continue;
        }
        cur_s = min(cur_s, it.start);
        cur_e = max(cur_e, it.end);
        remove_interval_at(intervals, pos);
    }
    if pos == intervals.len {
        guard intervals.try_push(quic::Interval { start: cur_s, end: cur_e }) else { return false; }
    }
    if intervals.len > 0 && intervals[0].start == 0 {
        contig = intervals[0].end;
    }
    return true;
}

fn h3_quic_find_or_add_uni(st: H3QuicHopState&, stream_id: u64) -> i64 {
    for i in st.uni_rx.len {
        if st.uni_rx[i].stream_id == stream_id { return i; }
    }
    guard st.uni_rx.try_push(H3QuicUniRx { stream_id: stream_id, .. }) else { return -1; }
    return st.uni_rx.len - 1;
}

fn h3_quic_record_uni_stream(
    st:        H3QuicHopState&,
    stream_id: u64,
    offset:    u64,
    data:      const u8[:],
    fin:       bool,
) {
    let idx = h3_quic_find_or_add_uni(st, stream_id);
    guard idx >= 0 && idx < st.uni_rx.len else { return; }
    let u .= st.uni_rx[idx];
    let end_off = goose_core::add_sat_u64(offset, data.len as u64);
    guard !u.fin || end_off <= u.final_size else {
        st.protocol_error = true;
        return;
    }
    guard !fin || ((!u.fin || end_off == u.final_size) && end_off >= (u.buf.len as u64)) else {
        st.protocol_error = true;
        return;
    }
    if data.len > 0 {
        guard end_off <= (u.buf.cap as u64) && end_off <= st.rx_data_window else {
            st.protocol_error = true;
            return;
        }
        let needed = end_off as i64;
        let off_i = offset as i64;
        if u.buf.len < needed {
            u.buf.resize(needed, 0);
        }
        guard off_i >= 0 && needed >= off_i && needed <= u.buf.len else {
            st.protocol_error = true;
            return;
        }
        core::copy_bytes_fast(u.buf[..], off_i, data);
        guard h3_quic_merge_interval(u.intervals, offset, end_off, u.contig) else {
            st.protocol_error = true;
            return;
        }
    }
    if fin {
        u.fin = true;
        u.final_size = end_off;
    }
    let has_new = u.contig > u.next_deliver;
    let at_fin = u.fin && !u.delivered_fin && u.contig >= u.final_size;
    guard has_new || at_fin else { return; }
    let start_i = u.next_deliver as i64;
    let end_i = u.contig as i64;
    guard start_i >= 0 && end_i >= start_i && end_i <= u.buf.len else {
        st.protocol_error = true;
        return;
    }
    let chunk = u.buf[start_i..end_i];
    u.next_deliver = u.contig;
    if at_fin { u.delivered_fin = true; }
    let err = http3::handle_stream_data(st.h3_conn, stream_id, false, chunk, at_fin);
    if err != rfc::H3_ERR_NO_ERROR { st.protocol_error = true; }
}

fn h3_quic_feed_data_chunk(
    st:       H3QuicHopState&,
    out_body: u8[>..]&,
    payload:  const u8[:],
) -> bool {
    var frame_buf: u8[..2064] = [];
    var rest = payload;
    while rest.len > 0 {
        let take = min(rest.len, H3_QUIC_DATA_SLICE_CAP);
        guard take > 0 && take <= rest.len else { return false; }
        frame_buf.clear();
        guard http3::encode_frame_header(frame_buf, rfc::H3_FRAME_DATA, take as u64) &&
            frame_buf.try_append(rest[..take]) else {
            return false;
        }
        let err = http3::handle_stream_data(st.h3_conn, st.req_sid, true, frame_buf[..], false);
        guard err == rfc::H3_ERR_NO_ERROR else { return false; }
        let _ = http3::drain_response_body(st.h3_conn, st.req_sid, out_body);
        guard out_body.len <= st.max_body_cap else { return false; }
        rest = rest[take..];
    }
    return true;
}

fn h3_quic_step_bidi_data_body(
    st:       H3QuicHopState&,
    resp_buf: const u8[:],
    out_body: u8[>..]&,
) -> bool {
    let avail = goose_core::sub_sat_u64(st.bidi_rx.contig, st.bidi_rx.next_deliver);
    guard avail > 0 else { return false; }
    let take = min(avail, st.bidi_rx.data_rem);
    let s = st.bidi_rx.next_deliver as i64;
    let e = (st.bidi_rx.next_deliver + take) as i64;
    guard s >= 0 && e >= s && e <= resp_buf.len else {
        st.protocol_error = true;
        return false;
    }
    st.bidi_rx.next_deliver += take;
    st.bidi_rx.data_rem -= take;
    if st.bidi_rx.data_rem == 0 {
        st.bidi_rx.in_data_frame = false;
    }
    if !h3_quic_feed_data_chunk(st, out_body, resp_buf[s..e]) {
        st.protocol_error = true;
        return false;
    }
    return true;
}

fn h3_quic_step_bidi_frame_hdr(
    st:       H3QuicHopState&,
    resp_buf: const u8[:],
) -> bool {
    let contig_i = st.bidi_rx.contig as i64;
    guard contig_i >= 0 && contig_i <= resp_buf.len else { return false; }
    let hdr, ok_h = http3::parse_frame_header(resp_buf[..contig_i], st.bidi_rx.next_deliver);
    guard ok_h else { return false; }
    if hdr.frame_type == rfc::H3_FRAME_DATA && hdr.payload_len > 0 {
        st.bidi_rx.next_deliver = goose_core::add_sat_u64(st.bidi_rx.next_deliver, hdr.header_len);
        st.bidi_rx.data_rem = hdr.payload_len;
        st.bidi_rx.in_data_frame = true;
        return true;
    }
    let total = goose_core::add_sat_u64(hdr.header_len, hdr.payload_len);
    let frame_end = goose_core::add_sat_u64(st.bidi_rx.next_deliver, total);
    guard frame_end <= st.bidi_rx.contig else { return false; }
    let f_start = st.bidi_rx.next_deliver as i64;
    let f_end = frame_end as i64;
    guard f_start >= 0 && f_end >= f_start && f_end <= resp_buf.len else { return false; }
    let frame_slice = resp_buf[f_start..f_end];
    st.bidi_rx.next_deliver = frame_end;
    let err = http3::handle_stream_data(st.h3_conn, st.req_sid, true, frame_slice, false);
    if err != rfc::H3_ERR_NO_ERROR {
        st.protocol_error = true;
        return false;
    }
    return true;
}

fn h3_quic_drain_bidi_frames(
    st:       H3QuicHopState&,
    resp_buf: const u8[:],
    out_body: u8[>..]&,
) {
    while !st.protocol_error && st.bidi_rx.next_deliver < st.bidi_rx.contig {
        let progressed = if st.bidi_rx.in_data_frame {
            h3_quic_step_bidi_data_body(st, resp_buf, out_body)
        } else {
            h3_quic_step_bidi_frame_hdr(st, resp_buf)
        };
        if !progressed { break; }
    }
    if !st.protocol_error && st.bidi_rx.fin && !st.bidi_rx.delivered_fin &&
        st.bidi_rx.contig >= st.bidi_rx.final_size {
        guard !st.bidi_rx.in_data_frame && st.bidi_rx.next_deliver == st.bidi_rx.final_size else {
            st.protocol_error = true;
            return;
        }
        st.bidi_rx.delivered_fin = true;
        let err = http3::handle_stream_data(st.h3_conn, st.req_sid, true, "", true);
        if err != rfc::H3_ERR_NO_ERROR { st.protocol_error = true; }
    }
}

inline fn h3_quic_validate_bidi_bounds(
    st:       const H3QuicHopState&,
    resp_len: i64,
    end_off:  u64,
    fin:      bool,
) -> bool {
    let body_cap_u = if st.max_body_cap > 0 { st.max_body_cap as! u64 } else { 0 };
    let max_wire = goose_core::add_sat_u64(body_cap_u, 65536);
    guard end_off <= st.rx_stream_window &&
          end_off <= st.rx_data_window &&
          end_off <= max_wire &&
          end_off <= 0x7FFFFFFFFFFFFFFF else {
        return false;
    }
    guard !st.bidi_rx.fin || end_off <= st.bidi_rx.final_size else { return false; }
    guard !fin || end_off >= (resp_len as u64) else { return false; }
    return true;
}

fn h3_quic_record_bidi_stream(
    st:       H3QuicHopState&,
    resp_buf: u8[>..]&,
    out_body: u8[>..]&,
    offset:   u64,
    data:     const u8[:],
    fin:      bool,
) {
    let end_off = goose_core::add_sat_u64(offset, data.len as u64);
    guard h3_quic_validate_bidi_bounds(st, resp_buf.len, end_off, fin) else {
        st.protocol_error = true;
        return;
    }
    if data.len > 0 {
        let needed = end_off as i64;
        let off_i = offset as i64;
        if resp_buf.len < needed {
            resp_buf.resize(needed, 0);
        }
        guard off_i >= 0 && needed >= off_i && needed <= resp_buf.len else {
            st.protocol_error = true;
            return;
        }
        core::copy_bytes_fast(resp_buf[..], off_i, data);
        let prev_contig = st.bidi_rx.contig;
        guard h3_quic_merge_interval(st.bidi_rx.intervals, offset, end_off, st.bidi_rx.contig) else {
            st.protocol_error = true;
            return;
        }
        if st.bidi_rx.contig > prev_contig {
            st.rx_data_consumed = goose_core::add_sat_u64(st.rx_data_consumed, st.bidi_rx.contig - prev_contig);
        }
    }
    if fin {
        st.bidi_rx.fin = true;
        st.bidi_rx.final_size = end_off;
    }
    h3_quic_drain_bidi_frames(st, resp_buf[..], out_body);
}

fn h3_quic_install_secrets(st: H3QuicHopState&) -> bool {
    var sec = tls::QuicTlsSecrets { .. };
    while tls::quic_tls_client_take_secrets(st.tls_cli, sec) {
        if sec.has_read {
            guard quic::install_tls_secret(st.conn, sec.level, true, sec.read_secret[..], sec.cipher_suite) else {
                return false;
            }
        }
        if sec.has_write {
            guard quic::install_tls_secret(st.conn, sec.level, false, sec.write_secret[..], sec.cipher_suite) else {
                return false;
            }
        }
    }
    return true;
}

fn h3_quic_send_initial(st: H3QuicHopState&, crypto_bytes: const u8[:], now_us: u64) -> bool {
    var plain: u8[..1350] = [];
    if crypto_bytes.len > 0 {
        guard quic::encode_crypto_frame(st.init_crypto_off, crypto_bytes, plain) else { return false; }
        st.init_crypto_off = goose_core::add_sat_u64(st.init_crypto_off, crypto_bytes.len as u64);
    }
    let hdr_overhead = 7 + st.conn.dcid.len + st.conn.scid.len + 1 + 2 + 2 + 16;
    let min_plain = 1200 - hdr_overhead;
    if plain.len < min_plain {
        guard quic::encode_padding_frame(plain, (min_plain - plain.len) as u64) else { return false; }
    }
    var ihdr = quic::QuicHeader {
        header_type:   quic::QuicHeaderType.Initial,
        version:       rfc::QUIC_VERSION_1,
        packet_number: st.next_init_pn,
        ..
    };
    guard ihdr.dcid.try_set(st.conn.dcid[..]) && ihdr.scid.try_set(st.conn.scid[..]) else { return false; }
    var pkt: u8[..1500] = [];
    guard quic::seal_packet_tracked(st.conn.tx_initial_space, ihdr, 2, plain[..], pkt) else { return false; }
    quic::record_sent(st.conn, quic::PnSpaceId.Initial, st.next_init_pn, pkt.len as u64, true, now_us);
    st.next_init_pn += 1;
    let _ = st.last_init_pkt.try_set(pkt[..]);
    return net::udp_sendto_dual(st.fd, pkt[..], st.dst_ip[..], st.dst_port) == (pkt.len as i32);
}

fn h3_quic_discard_initial_keys(st: H3QuicHopState&) {
    // RFC 9001 Section 4.9.1: Discarding Initial Keys - Zeroize Initial packet protection keys.
    quic::clear_space_keys(st.conn.initial_space);
    quic::clear_space_keys(st.conn.tx_initial_space);
    core::secure_zeroize_slice(st.conn.initial_crypto.buf[..]);
    core::secure_zeroize_slice(st.conn.initial_crypto.ooo_ring[..]);
    st.conn.initial_crypto = tls::QuicCryptoStream { .. };
    core::secure_zeroize_slice(st.last_init_pkt[..]);
    st.last_init_pkt.clear();
}

fn h3_quic_discard_handshake_keys(st: H3QuicHopState&) {
    // RFC 9001 Section 4.9.2: Discarding Handshake Keys - Zeroize Handshake packet protection keys.
    quic::clear_space_keys(st.conn.handshake_space);
    quic::clear_space_keys(st.conn.tx_handshake_space);
    core::secure_zeroize_slice(st.conn.handshake_crypto.buf[..]);
    core::secure_zeroize_slice(st.conn.handshake_crypto.ooo_ring[..]);
    st.conn.handshake_crypto = tls::QuicCryptoStream { .. };
    core::secure_zeroize_slice(st.last_hs_pkt[..]);
    st.last_hs_pkt.clear();
}

fn h3_quic_dispatch_1rtt_frame(
    st:       H3QuicHopState&,
    resp_buf: u8[>..]&,
    out_body: u8[>..]&,
    f:        const quic::QuicFrame&,
) {
    if f.frame_type == quic::QuicFrameType.ConnectionClose ||
        f.frame_type == quic::QuicFrameType.ConnectionCloseApp {
        st.peer_closed = true;
        return;
    }
    if f.frame_type == quic::QuicFrameType.ResetStream && f.stream_id == st.req_sid {
        st.protocol_error = true;
        return;
    }
    guard f.frame_type == quic::QuicFrameType.Stream else { return; }
    if (f.stream_id & 0x02) != 0 {
        h3_quic_record_uni_stream(st, f.stream_id, f.offset, f.payload, f.fin);
    } else if f.stream_id == st.req_sid {
        h3_quic_record_bidi_stream(st, resp_buf, out_body, f.offset, f.payload, f.fin);
    }
}

fn h3_quic_process_1rtt_plain(
    st:       H3QuicHopState&,
    resp_buf: u8[>..]&,
    out_body: u8[>..]&,
    plain:    const u8[:],
) {
    var idx: i64 = 0;
    loop {
        guard idx < plain.len && !st.protocol_error && !st.peer_closed else { break; }
        let f, ok = quic::decode_frame_cursor(plain, idx);
        if !ok { break; }
        h3_quic_dispatch_1rtt_frame(st, resp_buf, out_body, f);
    }
}

fn h3_quic_process_initial_crypto(
    st:         H3QuicHopState&,
    hrr_crypto: u8[>..]&,
    now_us:     u64,
) -> bool {
    let cli_st = tls::quic_tls_client_provide_crypto(
        st.tls_cli, tls::QuicTlsLevel.Initial, st.conn.initial_crypto.buf[..],
    );
    core::secure_zeroize_slice(st.conn.initial_crypto.buf[..]);
    st.conn.initial_crypto.buf.clear();
    guard cli_st != tls::QuicTlsStatus.AlertError && h3_quic_install_secrets(st) else { return false; }
    if st.conn.handshake_space.keys_installed || st.conn.tx_handshake_space.keys_installed {
        h3_quic_discard_initial_keys(st);
    }
    hrr_crypto.clear();
    if tls::quic_tls_client_drain_crypto(st.tls_cli, tls::QuicTlsLevel.Initial, hrr_crypto) > 0 {
        return h3_quic_send_initial(st, hrr_crypto[..], now_us);
    }
    return true;
}

fn h3_quic_process_handshake_crypto(st: H3QuicHopState&) -> bool {
    let cli_st = tls::quic_tls_client_provide_crypto(
        st.tls_cli, tls::QuicTlsLevel.Handshake, st.conn.handshake_crypto.buf[..],
    );
    core::secure_zeroize_slice(st.conn.handshake_crypto.buf[..]);
    st.conn.handshake_crypto.buf.clear();
    guard cli_st != tls::QuicTlsStatus.AlertError && h3_quic_install_secrets(st) else { return false; }
    if cli_st == tls::QuicTlsStatus.Established { st.tls_established = true; }
    return true;
}

fn h3_quic_process_crypto_level(
    st:         H3QuicHopState&,
    htype:      quic::QuicHeaderType,
    hrr_crypto: u8[>..]&,
    now_us:     u64,
) -> bool {
    if htype == quic::QuicHeaderType.Initial && st.conn.initial_crypto.buf.len > 0 {
        return h3_quic_process_initial_crypto(st, hrr_crypto, now_us);
    }
    if htype == quic::QuicHeaderType.Handshake && st.conn.handshake_crypto.buf.len > 0 {
        return h3_quic_process_handshake_crypto(st);
    }
    if htype == quic::QuicHeaderType.OneRtt && st.conn.app_crypto.buf.len > 0 {
        let cli_st = tls::quic_tls_client_provide_crypto(
            st.tls_cli, tls::QuicTlsLevel.Application, st.conn.app_crypto.buf[..],
        );
        core::secure_zeroize_slice(st.conn.app_crypto.buf[..]);
        st.conn.app_crypto.buf.clear();
        return cli_st != tls::QuicTlsStatus.AlertError;
    }
    return true;
}

inline fn h3_quic_lock_initial_dcid(st: H3QuicHopState&, pkt_raw: const u8[:]) {
    guard pkt_raw.len > 0 && !st.client_dcid_locked else { return; }
    let hdr, ok_h = quic_internal::parse_quic_long_header(
        pkt_raw, pkt_raw[0], quic_internal::QuicHeaderOptions { is_masked: true, .. },
    );
    if ok_h {
        if hdr.scid.len > 0 { let _ = st.conn.dcid.try_set(hdr.scid[..]); }
        st.client_dcid_locked = true;
    }
}

fn h3_quic_dispatch_packet_space(
    st:       H3QuicHopState&,
    resp_buf: u8[>..]&,
    out_body: u8[>..]&,
    pkt_raw:  const u8[:],
    htype:    quic::QuicHeaderType,
    res:      const quic::ProcessResult&,
    plain:    const u8[:],
) {
    if htype == quic::QuicHeaderType.Initial {
        h3_quic_lock_initial_dcid(st, pkt_raw);
        return;
    }
    if htype == quic::QuicHeaderType.Handshake {
        if res.needs_ack { st.hs_ack_needed = true; }
        return;
    }
    if htype == quic::QuicHeaderType.OneRtt {
        if st.tls_established {
            h3_quic_discard_initial_keys(st);
        }
        if res.needs_ack { st.app_ack_needed = true; }
        h3_quic_process_1rtt_plain(st, resp_buf, out_body, plain);
    }
}

fn h3_quic_discarded_coalesced_len(
    st:        const H3QuicHopState&,
    pkt_slice: const u8[:],
) -> i64, bool {
    guard pkt_slice.len >= 5 && (pkt_slice[0] & 0x80) != 0 else { return 0, false; }
    let hdr, ok_h = quic_internal::parse_quic_long_header(
        pkt_slice, pkt_slice[0], quic_internal::QuicHeaderOptions { is_masked: true, .. },
    );
    guard ok_h else { return 0, false; }
    let space_discarded = (hdr.header_type == quic::QuicHeaderType.Initial && !st.conn.initial_space.keys_installed)
        || (hdr.header_type == quic::QuicHeaderType.Handshake && !st.conn.handshake_space.keys_installed);
    guard space_discarded && hdr.payload_length <= (pkt_slice.len as u64) else { return 0, false; }
    let total_len = goose_core::add_sat_i64(hdr.pn_offset, hdr.payload_length as i64);
    guard total_len > 0 && total_len < pkt_slice.len else { return 0, false; }
    return total_len, true;
}

fn h3_quic_step_coalesced_packet(
    st:         H3QuicHopState&,
    resp_buf:   u8[>..]&,
    out_body:   u8[>..]&,
    hrr_crypto: u8[>..]&,
    dgram:      const u8[:],
    off:        i64&,
    now_us:     u64,
) -> bool {
    let cur_off = off;
    guard cur_off >= 0 && cur_off < dgram.len else { return false; }
    let pkt_rem = dgram[cur_off..];
    var ack = quic::AckFrame { .. };
    var plain: u8[..16384] = [];
    var htype = quic::QuicHeaderType.Initial;
    let consumed, res = quic::process_coalesced_packet(
        st.conn, pkt_rem, dgram.len, now_us, ack, plain, htype,
    );
    if !res.handled || consumed <= 0 {
        if st.conn.state == quic::QuicConnState.Draining || st.conn.state == quic::QuicConnState.Closing {
            st.peer_closed = true;
            return false;
        }
        let skip_len, ok_skip = h3_quic_discarded_coalesced_len(st, pkt_rem);
        guard ok_skip else { return false; }
        off = goose_core::add_sat_i64(cur_off, skip_len);
        return true;
    }
    h3_quic_dispatch_packet_space(st, resp_buf, out_body, pkt_rem, htype, res, plain[..]);
    if st.conn.state == quic::QuicConnState.Draining || st.conn.state == quic::QuicConnState.Closing {
        st.peer_closed = true;
    }
    guard h3_quic_process_crypto_level(st, htype, hrr_crypto, now_us) else {
        st.protocol_error = true;
        return false;
    }
    guard consumed <= pkt_rem.len else { return false; }
    off = goose_core::add_sat_i64(cur_off, consumed);
    return true;
}

fn h3_quic_feed_datagram(
    st:         H3QuicHopState&,
    resp_buf:   u8[>..]&,
    out_body:   u8[>..]&,
    hrr_crypto: u8[>..]&,
    dgram:      const u8[:],
    now_us:     u64,
) -> bool {
    var off: i64 = 0;
    loop {
        guard off >= 0 && off < dgram.len && !st.protocol_error else { break; }
        guard h3_quic_step_coalesced_packet(st, resp_buf, out_body, hrr_crypto, dgram, off, now_us) else {
            break;
        }
    }
    return !st.protocol_error;
}

// QUIC TLS 1.3 emits plaintext SNI in Initial ClientHello; block encrypted H3 whenever ECH applies.
fn is_h3_quic_blocked_by_ech(
    session:  client::Session&,
    host_str: const u8[:],
    now_sec:  i64,
) -> bool {
    if session.enable_ech { return true; }
    return session.auto_ech_discovery &&
        has_fresh_cached_https_ech_flag(session.dns_cache, host_str, now_sec);
}

fn h3_hash_session_tls_policy(
    session:  const client::Session&,
    host_str: const u8[:] = "",
    now_sec:  i64         = 0,
) -> u64 {
    let host_is_hsts = host_str.len > 0 && session.enable_hsts && session.hsts.is_hsts_host(host_str, now_sec);
    let eff_insecure = session.insecure_skip_verify && !host_is_hsts;
    var h = (if !eff_insecure { 1 } else { 0 }) as u64;
    h = core::hash_combine_u64(h, if session.enable_ech { 1 } else { 0 });
    h = core::hash_combine_u64(h, if session.tls_use_system_roots { 1 } else { 0 });
    h = core::hash_combine_u64(h, if session.tls_enable_pq_hybrid { 1 } else { 0 });
    h = core::hash_combine_u64(h, if session.enable_early_data { 1 } else { 0 });
    h = core::hash_combine_u64(h, if session.tls_require_ocsp_stapling { 1 } else { 0 });
    let backend_tag: u64 = match session.tls_backend {
        PureGoose => 1,
        SystemOpenSsl => 2,
        SystemSchannel => 3,
        SystemSecureTransport => 4,
        Auto => 5,
        SystemOnly => 6,
    };
    h = core::hash_combine_u64(h, backend_tag);
    let min_ver_tag: u64 = if session.tls_min_version == tls::TlsMinVersion.Tls13 { 2 } else { 1 };
    h = core::hash_combine_u64(h, min_ver_tag);
    h = core::hash_combine_u64(h, session.tls_expired_leaf_grace_sec as! u64);
    h = core::hash_combine_u64(h, tls::trust_store_policy_hash(session.trust_store));
    h = core::hash_combine_u64(h, core::wyhash64(session.tls_ca_file[..], 0));
    h = core::hash_combine_u64(h, core::wyhash64(session.tls_crl_file[..], 0));
    h = core::hash_combine_u64(h, core::wyhash64(session.tls_client_cert_file[..], 0));
    h = core::hash_combine_u64(h, core::wyhash64(session.tls_client_key_file[..], 0));
    return h;
}

fn ensure_h3_session_tag(session: client::Session&) -> u64 {
    if session.h3_session_tag == 0 {
        // Defense(shared-session-tag): Use client::alloc_client_session_tag so eager factory
        // sessions and lazy zero-tag sessions never collide on the same session_tag.
        session.h3_session_tag = client::alloc_client_session_tag();
    }
    return session.h3_session_tag;
}

fn h3_ep_flush_tx(slot: H3PooledEndpointSlot&, now_ns: u64) {
    guard slot.fd > 0 && slot.qep.slot_idx >= 0 else { return; }
    var out_pkt: u8[..1500] = [];
    var out_ip:  u8[..64]   = [];
    var out_p:   u16        = 0;
    for _ in 64 {
        guard quic::quic_endpoint_poll_transmit(slot.qep, now_ns, out_pkt, out_ip, out_p) else {
            break;
        }
        let dst_ip = if out_ip.len > 0 { out_ip[..] } else { slot.peer_ip[..] };
        let dst_p = if out_p > 0 { out_p } else { slot.peer_port };
        let _ = net::udp_sendto_dual(slot.fd, out_pkt[..], dst_ip, dst_p);
    }
}

fn h3_ep_close_slot(slot_idx: i64) {
    guard slot_idx >= 0 && slot_idx < g_h3_ep_pool.len else { return; }
    guard g_h3_ep_pool[slot_idx].molt.phase == core::MoltPhase.Live else { return; }
    let gen = g_h3_ep_pool[slot_idx].molt.generation;
    let slot .= g_h3_ep_pool[slot_idx].value;
    if slot.qep.slot_idx >= 0 {
        if slot.conn_id > 0 {
            quic::quic_endpoint_close_conn(slot.qep, slot.conn_id, rfc::H3_ERR_NO_ERROR, "");
            h3_ep_flush_tx(slot, max(core::sim_now_ns(), 0) as u64);
        }
        quic::quic_endpoint_close(slot.qep);
    }
    http3::close_connection(slot.h3_conn);
    if slot.ep_poll >= 0 {
        net::epoll_close(slot.ep_poll);
    }
    if slot.fd > 0 {
        net::tcp_close(slot.fd);
    }
    let h = core::NestHandle { slot_idx: slot_idx, generation: gen };
    if core::nest_release(g_h3_ep_pool[..], g_h3_ep_fs, h) {
        let _ = core::nest_arena_trim(g_h3_ep_pool, g_h3_ep_fs);
    }
}

fn close_session_h3_endpoints(session: client::Session&) {
    guard session.h3_session_tag > 0 else { return; }
    var i = g_h3_ep_pool.len;
    while i > 0 {
        if i > g_h3_ep_pool.len { i = g_h3_ep_pool.len; }
        guard i > 0 else { break; }
        i -= 1;
        guard i < g_h3_ep_pool.len else { break; }
        let ns .= g_h3_ep_pool[i];
        if ns.molt.phase == core::MoltPhase.Live && ns.value.session_tag == session.h3_session_tag {
            h3_ep_close_slot(i);
        }
    }
}

// Defense(h3-pool-isolation-race): Matches isolation_hash on pooled H3 endpoint checks when non-zero.
fn has_pooled_h3_endpoint(
    session:        const client::Session&,
    origin_buf:     const u8[:],
    now_sec:        i64 = 0,
    isolation_hash: u64 = 0,
) -> bool {
    guard session.h3_session_tag > 0 && !session.enable_ech else { return false; }
    let parsed_o, o_err = url::parse(origin_buf);
    let host_str = if o_err == url::ParseError.None { parsed_o.hostname() } else { "" };
    let eff_now_sec = if now_sec > 0 {
        now_sec
    } else {
        div_euclid(client::effective_clock_us(session), 1000000)
    };
    let p_hash = h3_hash_session_tls_policy(session, host_str, eff_now_sec);
    for i in g_h3_ep_pool.len {
        guard i >= 0 && i < g_h3_ep_pool.len else { break; }
        let ns .= g_h3_ep_pool[i];
        guard ns.molt.phase == core::MoltPhase.Live else { continue; }
        let s .= ns.value;
        let iso_ok = isolation_hash == 0 || s.isolation_hash == isolation_hash;
        if s.established && s.session_tag == session.h3_session_tag &&
            s.origin_key[..] == origin_buf && s.policy_hash == p_hash && iso_ok &&
            s.h3_conn.state == http3::ConnState.Active && !s.h3_conn.goaway_received {
            return true;
        }
    }
    return false;
}

fn h3_initiate_key_update_for_origin(
    session:    const client::Session&,
    origin_buf: const u8[:],
) -> bool {
    guard session.h3_session_tag > 0 else { return false; }
    for i in g_h3_ep_pool.len {
        guard i >= 0 && i < g_h3_ep_pool.len else { break; }
        let ns .= g_h3_ep_pool[i];
        guard ns.molt.phase == core::MoltPhase.Live else { continue; }
        let s .= ns.value;
        if s.established && s.session_tag == session.h3_session_tag &&
            s.origin_key[..] == origin_buf && s.conn_id > 0 {
            let ok = quic::quic_endpoint_initiate_key_update(s.qep, s.conn_id);
            if ok {
                h3_ep_flush_tx(s, max(core::sim_now_ns(), 0) as u64);
            }
            return ok;
        }
    }
    return false;
}

fn h3_hash_auth_binding(session: const client::Session&, headers: const http::HeaderMap&) -> u64 {
    let h0: u64 = if session.creds.has_credentials {
        core::hash_combine_u64(
            core::hash_combine_u64(0, core::wyhash64(session.creds.username[..], 1)),
            core::wyhash64(session.creds.password[..], 2),
        )
    } else {
        0
    };
    let auth_hdr = http::get_header(headers, "authorization");
    let h1 = if auth_hdr.len > 0 { core::hash_combine_u64(h0, core::wyhash64(auth_hdr, 3)) } else { h0 };
    let pauth_hdr = http::get_header(headers, "proxy-authorization");
    return if pauth_hdr.len > 0 { core::hash_combine_u64(h1, core::wyhash64(pauth_hdr, 4)) } else { h1 };
}

fn h3_hash_session_headers_isolation(
    session:  const client::Session&,
    headers:  const http::HeaderMap&,
    host_str: const u8[:],
) -> u64 {
    let h0 = core::hash_combine_u64(2, core::wyhash64(host_str, 1));
    return core::hash_combine_u64(h0, h3_hash_auth_binding(session, headers));
}

fn h3_hash_isolation(
    session:  const client::Session&,
    ctx:      const RequestExecutionContext&,
    host_str: const u8[:],
) -> u64 {
    // Defense(h3-pool-isolation): Mirror build_live_hop_pool_key (NIK, tenant_id_hash,
    // socket_auth_binding) so cross-site, cross-tenant, and differently-authed H3 requests
    // never coalesce onto one QUIC connection.
    let site_site = if ctx.top_frame_origin.host.len > 0 {
        ctx.top_frame_origin.host[..]
    } else if !ctx.site_for_cookies.is_null && ctx.site_for_cookies.registrable_domain.len > 0 {
        ctx.site_for_cookies.registrable_domain[..]
    } else {
        host_str
    };
    var h = core::hash_combine_u64(1, core::wyhash64(site_site, 1));
    h = core::hash_combine_u64(h, if ctx.had_cross_site_hop { 1 } else { 0 });
    if ctx.has_initiator && ctx.initiator.host.len > 0 {
        h = core::hash_combine_u64(h, core::wyhash64(ctx.initiator.host[..], ctx.initiator.port as u64));
    }
    if ctx.top_frame_origin.host.len > 0 {
        h = core::hash_combine_u64(
            h, core::wyhash64(ctx.top_frame_origin.host[..], ctx.top_frame_origin.port as u64),
        );
    }
    return core::hash_combine_u64(h, h3_hash_auth_binding(session, ctx.headers));
}

fn h3_ep_find_pooled_slot(
    session_tag:    u64,
    origin_key:     const u8[:],
    policy_hash:    u64,
    target_port:    u16,
    isolation_hash: u64         = 0,
    chosen_ip:      const u8[:] = "",
) -> i64 {
    let has_ip = chosen_ip.len > 0;
    var c_addr = url::IpAddr { .. };
    var ok_c = false;
    if has_ip {
        c_addr, ok_c = net::canonicalize_udp_peer_ip(chosen_ip);
    }
    for i in g_h3_ep_pool.len {
        guard i >= 0 && i < g_h3_ep_pool.len else { break; }
        let ns .= g_h3_ep_pool[i];
        guard ns.molt.phase == core::MoltPhase.Live else { continue; }
        let s .= ns.value;
        let ip_ok = !has_ip || (ok_c && url::ip_addr_equals(s.expected_addr, c_addr)) ||
            s.peer_ip[..] == chosen_ip;
        if s.established && s.session_tag == session_tag &&
            s.origin_key[..] == origin_key && s.policy_hash == policy_hash &&
            s.peer_port == target_port && s.isolation_hash == isolation_hash && ip_ok &&
            s.qep.slot_idx >= 0 &&
            s.h3_conn.state == http3::ConnState.Active && !s.h3_conn.goaway_received {
            return i;
        }
    }
    return -1;
}

fn h3_ep_alloc_slot() -> i64 {
    let h, ok = core::nest_arena_acquire(
        g_h3_ep_pool, g_h3_ep_fs, H3_QUIC_POOL_CAP as i32, H3PooledEndpointSlot { .. },
    );
    if ok {
        return h.slot_idx;
    }
    var oldest_idx: i64 = -1;
    var oldest_ns:  i64 = 0;
    for i in g_h3_ep_pool.len {
        let ns .= g_h3_ep_pool[i];
        guard ns.molt.phase == core::MoltPhase.Live && ns.value.in_use <= 0 else { continue; }
        if oldest_idx < 0 || ns.value.last_used_ns < oldest_ns {
            oldest_ns = ns.value.last_used_ns;
            oldest_idx = i;
        }
    }
    guard oldest_idx >= 0 else { return -1; }
    h3_ep_close_slot(oldest_idx);
    let h2, ok2 = core::nest_arena_acquire(
        g_h3_ep_pool, g_h3_ep_fs, H3_QUIC_POOL_CAP as i32, H3PooledEndpointSlot { .. },
    );
    return if ok2 { h2.slot_idx } else { -1 };
}

fn h3_ep_recv_dgrams(slot: H3PooledEndpointSlot&, wait_ms: i32, now_ns: u64) -> i32 {
    var efds: i64[..4] = [];
    var eud:  u64[..4] = [];
    let ready = net::epoll_wait(slot.ep_poll, efds, eud, max(wait_ms, 1));
    if ready < 0 { return -1; }
    if ready == 0 { return 0; }

    var rx_buf:    u8[2048] = [0; 2048];
    var peer_ip:   u8[128]  = [0; 128];
    var peer_len:  i32      = 0;
    var peer_port: u16      = 0;
    var accepted:  i32      = 0;
    for _ in 32 {
        let got = net::udp_recvfrom_dual(slot.fd, rx_buf[..], peer_ip[..], peer_len, peer_port);
        if got <= 0 || got > rx_buf.len { break; }
        guard peer_port == slot.peer_port && peer_len > 0 && peer_len <= 128 else { continue; }
        let actual, ok_a = net::canonicalize_udp_peer_ip(peer_ip[..peer_len]);
        guard ok_a && url::ip_addr_equals(actual, slot.expected_addr) else { continue; }
        let _ = quic::quic_endpoint_feed_datagram(
            slot.qep, rx_buf[..got], slot.peer_ip[..], slot.peer_port, now_ns,
        );
        accepted += 1;
    }
    return accepted;
}

fn h3_ep_feed_chunk_bounded(
    slot:          H3PooledEndpointSlot&,
    stream_id:     u64,
    is_bidi:       bool,
    data:          const u8[:],
    out_fin:       bool,
    drain_sid:     u64,
    has_drain_sid: bool,
    out_body:      u8[>..]&,
    max_body:      i64,
) -> bool {
    if data.len == 0 {
        guard !out_fin else {
            return http3::handle_stream_data(slot.h3_conn, stream_id, is_bidi, "", true) == rfc::H3_ERR_NO_ERROR;
        }
        return true;
    }
    // Defense(h3-uni-no-slice): Keep unidirectional streams (e.g. QPACK encoder) intact in one
    // handle_stream_data call so instructions spanning 16 KiB cannot overflow the 8448 B work_buf.
    if !is_bidi {
        return http3::handle_stream_data(slot.h3_conn, stream_id, false, data, out_fin) == rfc::H3_ERR_NO_ERROR;
    }
    let data_n = data.len;
    var off: i64 = 0;
    while off >= 0 && off < data_n {
        let take = min(data_n - off, 16384);
        let end_off = off + take;
        guard take > 0 && end_off >= off && end_off <= data_n else { return false; }
        let is_last_fin = out_fin && end_off >= data_n;
        let h_err = http3::handle_stream_data(slot.h3_conn, stream_id, is_bidi, data[off..end_off], is_last_fin);
        guard h_err == rfc::H3_ERR_NO_ERROR else { return false; }
        if has_drain_sid && is_bidi && stream_id == drain_sid {
            let _ = http3::drain_response_body(slot.h3_conn, stream_id, out_body);
            guard out_body.len <= max_body else { return false; }
        }
        off = end_off;
    }
    return true;
}

// Defense(h3-fin-once): Breaks as soon as out_fin is delivered (and skips duplicate FIN on bidi
// streams) because ep_read_stream_bytes can repeat out_fin=true past rx_final_size.
// Defense(h3-body-drain-bounded): Slices reads to 16 KiB and drains response body into out_body
// per slice when draining a request stream, preventing H3ConnLargeBuf (64 KiB) overflow.
fn h3_ep_pump_readable_stream(
    slot:          H3PooledEndpointSlot&,
    stream_id:     u64,
    chunk:         u8[>..]&,
    out_body:      u8[>..]&,
    drain_sid:     u64  = 0,
    has_drain_sid: bool = false,
    max_body:      i64  = H3_QUIC_DEFAULT_MAX_BODY,
) -> bool {
    let is_bidi = (stream_id & 0x02) == 0;
    for _ in 32 {
        chunk.clear();
        var out_fin = false;
        let nr = quic::quic_endpoint_stream_read(slot.qep, slot.conn_id, stream_id, chunk, out_fin);
        guard nr >= 0 else { return true; }
        let s_idx, found_s = http3::find_stream_idx(slot.h3_conn, stream_id);
        let already_fin = is_bidi && found_s && s_idx >= 0 && s_idx < slot.h3_conn.streams.len &&
            slot.h3_conn.streams[s_idx].fin_received;
        let eff_fin = out_fin && !already_fin;
        if nr > 0 || eff_fin {
            guard h3_ep_feed_chunk_bounded(
                slot, stream_id, is_bidi, chunk[..], eff_fin, drain_sid, has_drain_sid, out_body, max_body,
            ) else {
                return false;
            }
        }
        if out_fin || nr == 0 { return true; }
    }
    return true;
}

fn h3_ep_drain_events_core(
    slot:          H3PooledEndpointSlot&,
    req_sid:       u64,
    has_req_sid:   bool,
    out_body:      u8[>..]&,
    has_drain_sid: bool,
    max_body:      i64,
) -> bool {
    var ev = quic::QuicEndpointEvent { .. };
    var chunk: u8[>..] = [];
    for _ in 128 {
        guard quic::quic_endpoint_poll_event(slot.qep, ev) else { break; }
        if ev.kind == quic::QuicEndpointEventKind.HandshakeComplete {
            slot.established = true;
        } else if ev.kind == quic::QuicEndpointEventKind.ConnectionClosed {
            slot.established = false;
            slot.h3_conn.state = http3::ConnState.Closed;
            return false;
        } else if ev.kind == quic::QuicEndpointEventKind.StreamReset {
            if has_req_sid && ev.stream_id == req_sid { return false; }
        } else if ev.kind == quic::QuicEndpointEventKind.StreamReadable {
            guard h3_ep_pump_readable_stream(
                slot, ev.stream_id, chunk, out_body, req_sid, has_drain_sid, max_body,
            ) else {
                return false;
            }
        }
    }
    if slot.preambles_sent && slot.qdec_sid > 0 {
        var qdec_buf: u8[>..] = [];
        if http3::drain_qpack_decoder_stream(slot.h3_conn, qdec_buf) > 0 {
            let _, _ = quic::quic_endpoint_stream_write(
                slot.qep, slot.conn_id, slot.qdec_sid, qdec_buf[..], false,
            );
        }
    }
    return true;
}

fn h3_ep_drain_events(
    slot:        H3PooledEndpointSlot&,
    req_sid:     u64,
    has_req_sid: bool,
) -> bool {
    var unused_body: u8[>..] = [];
    return h3_ep_drain_events_core(slot, req_sid, has_req_sid, unused_body, false, H3_QUIC_DEFAULT_MAX_BODY);
}

fn h3_ep_calc_wait_ms(slot: const H3PooledEndpointSlot&, now_ns: u64, deadline_ns: i64) -> i32 {
    let rem_ms = div_euclid(goose_core::sub_sat_i64(deadline_ns, now_ns as! i64), 1000000);
    var cap_ms = min(max(rem_ms, 1), H3_QUIC_PTO_SLICE_MS);
    let q_tmo = quic::quic_endpoint_next_timeout_ns(slot.qep);
    if q_tmo > 0 {
        let q_rem_ms = div_euclid(goose_core::sub_sat_u64(q_tmo, now_ns), 1000000);
        cap_ms = min(cap_ms, max(q_rem_ms as i64, 1));
    }
    return max(cap_ms, 1) as i32;
}

fn h3_ep_step_io_into(
    slot:        H3PooledEndpointSlot&,
    deadline_ns: i64,
    req_sid:     u64,
    has_req_sid: bool,
    out_body:    u8[>..]&,
    max_body:    i64,
) -> bool {
    let cur_ns = max(core::sim_now_ns(), 0) as u64;
    let q_tmo = quic::quic_endpoint_next_timeout_ns(slot.qep);
    if q_tmo > 0 && cur_ns >= q_tmo {
        quic::quic_endpoint_on_timeout(slot.qep, cur_ns);
    }
    h3_ep_flush_tx(slot, cur_ns);
    guard h3_ep_drain_events_core(slot, req_sid, has_req_sid, out_body, has_req_sid, max_body) else { return false; }

    let wait_ms = h3_ep_calc_wait_ms(slot, cur_ns, deadline_ns);
    let rx_rc = h3_ep_recv_dgrams(slot, wait_ms, max(core::sim_now_ns(), 0) as u64);
    guard rx_rc >= 0 else { return false; }

    let after_ns = max(core::sim_now_ns(), 0) as u64;
    let after_tmo = quic::quic_endpoint_next_timeout_ns(slot.qep);
    if after_tmo > 0 && after_ns >= after_tmo {
        quic::quic_endpoint_on_timeout(slot.qep, after_ns);
    }
    h3_ep_flush_tx(slot, after_ns);
    return h3_ep_drain_events_core(slot, req_sid, has_req_sid, out_body, has_req_sid, max_body);
}

fn h3_ep_step_io(
    slot:        H3PooledEndpointSlot&,
    deadline_ns: i64,
    req_sid:     u64,
    has_req_sid: bool,
) -> bool {
    let cur_ns = max(core::sim_now_ns(), 0) as u64;
    let q_tmo = quic::quic_endpoint_next_timeout_ns(slot.qep);
    if q_tmo > 0 && cur_ns >= q_tmo {
        quic::quic_endpoint_on_timeout(slot.qep, cur_ns);
    }
    h3_ep_flush_tx(slot, cur_ns);
    guard h3_ep_drain_events(slot, req_sid, has_req_sid) else { return false; }

    let wait_ms = h3_ep_calc_wait_ms(slot, cur_ns, deadline_ns);
    let rx_rc = h3_ep_recv_dgrams(slot, wait_ms, max(core::sim_now_ns(), 0) as u64);
    guard rx_rc >= 0 else { return false; }

    let after_ns = max(core::sim_now_ns(), 0) as u64;
    let after_tmo = quic::quic_endpoint_next_timeout_ns(slot.qep);
    if after_tmo > 0 && after_ns >= after_tmo {
        quic::quic_endpoint_on_timeout(slot.qep, after_ns);
    }
    h3_ep_flush_tx(slot, after_ns);
    return h3_ep_drain_events(slot, req_sid, has_req_sid);
}

fn h3_ep_send_preambles(slot: H3PooledEndpointSlot&) -> bool {
    guard !slot.preambles_sent else { return true; }
    let c_sid, ok_c = quic::quic_endpoint_open_uni_stream(slot.qep, slot.conn_id);
    let e_sid, ok_e = quic::quic_endpoint_open_uni_stream(slot.qep, slot.conn_id);
    let d_sid, ok_d = quic::quic_endpoint_open_uni_stream(slot.qep, slot.conn_id);
    guard ok_c && ok_e && ok_d else { return false; }

    var ctrl_b: u8[..128] = [];
    var qenc_b: u8[..16]  = [];
    var qdec_b: u8[..16]  = [];
    guard http3::encode_client_preambles(slot.h3_conn, ctrl_b, qenc_b, qdec_b) else { return false; }

    let _, w1 = quic::quic_endpoint_stream_write(slot.qep, slot.conn_id, c_sid, ctrl_b[..], false);
    let _, w2 = quic::quic_endpoint_stream_write(slot.qep, slot.conn_id, e_sid, qenc_b[..], false);
    let _, w3 = quic::quic_endpoint_stream_write(slot.qep, slot.conn_id, d_sid, qdec_b[..], false);
    guard w1 && w2 && w3 else { return false; }

    slot.ctrl_sid = c_sid;
    slot.qenc_sid = e_sid;
    slot.qdec_sid = d_sid;
    slot.h3_conn.state = http3::ConnState.Active;
    slot.preambles_sent = true;
    h3_ep_flush_tx(slot, max(core::sim_now_ns(), 0) as u64);
    return true;
}

fn h3_ep_open_and_dial_slot(
    session:        client::Session&,
    current_url:    const url::Url&,
    origin_buf:     const u8[:],
    chosen_ip:      const u8[:],
    target_port:    u16,
    hs_tmo_ms:      u32,
    now_sec:        i64,
    isolation_hash: u64 = 0,
) -> i64 {
    let host_str = current_url.hostname();
    guard !is_h3_quic_blocked_by_ech(session, host_str, now_sec) else { return -1; }
    let exp_addr, ok_exp = net::canonicalize_udp_peer_ip(chosen_ip);
    guard ok_exp else { return -1; }

    let s_tag = ensure_h3_session_tag(session);
    let ticket_tenant = core::hash_combine_u64(s_tag, isolation_hash);
    let host_is_hsts = session.enable_hsts && session.hsts.is_hsts_host(host_str, now_sec);
    let eff_insecure = session.insecure_skip_verify && !host_is_hsts;
    var tls_cfg = tls::ClientHandshakeConfig { .. };
    defer core::secure_zeroize_32(tls_cfg.client_priv_seed);
    defer release_pure_tls_client_config_handles(tls_cfg, session.trust_store);
    let prep_err = prepare_pure_tls_client_config(
        session, host_str, "", eff_insecure, hs_tmo_ms, now_sec, tls_cfg, "h3",
        target_port, ticket_tenant,
    );
    guard http::ok(prep_err) else { return -1; }

    let ep_cfg = quic::QuicEndpointConfig {
        accept_incoming:         false,
        enable_retry:            true,
        preferred_version:       rfc::QUIC_VERSION_1,
        max_conns:               8,
        idle_timeout_ms:         30000,
        max_datagram_frame_size: 65535,
        alpn_wire:               "\x02h3",
        tls_backend:             session.tls_backend,
        ..
    };
    var qep, ok_q = quic::quic_endpoint_open(ep_cfg);
    guard ok_q else { return -1; }

    let flags: i32 = if chosen_ip.contains_byte(':') { 2 } else { 0 };
    let fd = net::udp_open_dual("", 0, flags);
    guard fd > 0 else {
        quic::quic_endpoint_close(qep);
        return -1;
    }
    let ep_poll = net::epoll_create();
    guard ep_poll >= 0 && net::epoll_add(ep_poll, fd, net::EPOLL_READ, 1) else {
        if ep_poll >= 0 { net::epoll_close(ep_poll); }
        net::tcp_close(fd);
        quic::quic_endpoint_close(qep);
        return -1;
    }

    let now_ns = max(core::sim_now_ns(), 0) as u64;
    let conn_id, ok_d = quic::quic_endpoint_dial(qep, chosen_ip, target_port, "\x02h3", tls_cfg, now_ns);
    guard ok_d && conn_id > 0 else {
        net::epoll_close(ep_poll);
        net::tcp_close(fd);
        quic::quic_endpoint_close(qep);
        return -1;
    }
    let _ = quic::quic_endpoint_set_cc(qep, conn_id, quic::QuicCcAlgorithm.Bbr);

    let p_hash = h3_hash_session_tls_policy(session, host_str, now_sec);
    let slot_idx = h3_ep_alloc_slot();
    guard slot_idx >= 0 && slot_idx < g_h3_ep_pool.len &&
        g_h3_ep_pool[slot_idx].molt.phase == core::MoltPhase.Live else {
        net::epoll_close(ep_poll);
        net::tcp_close(fd);
        quic::quic_endpoint_close(qep);
        return -1;
    }
    let h3_settings = if session.profile_spec.h3.max_field_section_size > 0 {
        session.profile_spec.h3
    } else {
        rfc::H3Settings { .. }
    };
    g_h3_ep_pool[slot_idx].value = H3PooledEndpointSlot {
        session_tag:                s_tag,
        policy_hash:                p_hash,
        isolation_hash:             isolation_hash,
        peer_port:                  target_port,
        expected_addr:              exp_addr,
        fd:                         fd,
        ep_poll:                    ep_poll,
        qep:                        qep,
        conn_id:                    conn_id,
        h3_conn:                    http3::new_client_connection(h3_settings),
        last_used_ns:               core::sim_now_ns(),
        local_max_dgram_frame_size: ep_cfg.max_datagram_frame_size,
        ..
    };
    guard g_h3_ep_pool[slot_idx].value.origin_key.try_set(origin_buf) &&
        g_h3_ep_pool[slot_idx].value.peer_ip.try_set(chosen_ip) else {
        h3_ep_close_slot(slot_idx);
        return -1;
    }
    h3_ep_flush_tx(g_h3_ep_pool[slot_idx].value, now_ns);
    return slot_idx;
}

// Drives an in-progress pooled QUIC endpoint handshake up to `deadline_ns`.
// Returns `(established, failed)`.
fn h3_ep_drive_handshake_until(slot_idx: i64, deadline_ns: i64) -> bool, bool {
    guard slot_idx >= 0 && slot_idx < g_h3_ep_pool.len &&
        g_h3_ep_pool[slot_idx].molt.phase == core::MoltPhase.Live else {
        return false, true;
    }
    let slot .= g_h3_ep_pool[slot_idx].value;
    if slot.established {
        return h3_ep_send_preambles(slot), !slot.preambles_sent;
    }
    while core::sim_now_ns() < deadline_ns {
        guard h3_ep_step_io(slot, deadline_ns, 0, false) else {
            return false, true;
        }
        if slot.established {
            let ok_pre = h3_ep_send_preambles(slot);
            return ok_pre, !ok_pre;
        }
    }
    return false, false;
}

fn h3_ep_stream_write_all(
    slot:        H3PooledEndpointSlot&,
    stream_id:   u64,
    payload:     const u8[:],
    fin:         bool,
    deadline_ns: i64,
) -> bool {
    var off: i64 = 0;
    loop {
        let is_last = fin;
        let rem_slice = if off >= 0 && off < payload.len { payload[off..] } else { "" };
        let written, ok_w = quic::quic_endpoint_stream_write(
            slot.qep, slot.conn_id, stream_id, rem_slice, is_last,
        );
        guard ok_w else { return false; }
        let adv = max(written, 0);
        off = if off <= goose_core::I64_MAX - adv { off + adv } else { goose_core::I64_MAX };
        if off >= payload.len {
            h3_ep_flush_tx(slot, max(core::sim_now_ns(), 0) as u64);
            return true;
        }
        guard core::sim_now_ns() < deadline_ns else { return false; }
        guard h3_ep_step_io(slot, deadline_ns, stream_id, true) else { return false; }
    }
    return false;
}

fn h3_ep_send_body_and_trailers(
    slot:         H3PooledEndpointSlot&,
    sid:          u64,
    eff_body:     const u8[:],
    has_trailers: bool,
    req_trailers: const http::HeaderMap&,
    deadline_ns:  i64,
) -> bool {
    let body_n = eff_body.len;
    var off:       i64     = 0;
    var data_wire: u8[>..] = [];
    while off >= 0 && off < body_n {
        let take = min(eff_body.len - off, 16384);
        let end_off = off + take;
        guard take > 0 && end_off >= off && end_off <= eff_body.len else { return false; }
        let send_fin = end_off >= eff_body.len && !has_trailers;
        data_wire.clear();
        let body_chunk = eff_body[off..end_off];
        guard http3::send_request_data(
            slot.h3_conn, sid, body_chunk, send_fin, data_wire,
        ) && h3_ep_stream_write_all(slot, sid, data_wire[..], send_fin, deadline_ns) else {
            return false;
        }
        off += take;
    }
    if has_trailers {
        data_wire.clear();
        guard http3::send_request_trailers(slot.h3_conn, sid, req_trailers, data_wire) &&
            h3_ep_stream_write_all(slot, sid, data_wire[..], true, deadline_ns) else {
            return false;
        }
    }
    return true;
}

fn h3_ep_send_request_stream(
    slot:        H3PooledEndpointSlot&,
    sid:         u64,
    ctx:         const RequestExecutionContext&,
    current_url: const url::Url&,
    deadline_ns: i64,
) -> bool {
    var path_buf: u8[..2048] = [];
    guard format_h2_request_target_path(current_url, path_buf) else { return false; }
    var auth_buf: u8[..300] = [];
    url::format_outgoing_host(current_url, auth_buf);

    var hop_hdrs = http::HeaderMap { .. };
    var unframed_body: u8[>..] = [];
    var req_trailers = http::HeaderMap { .. };
    if ctx.body_prechunked {
        guard prepare_unframed_h2_h3_request(
            ctx.headers, ctx.body[..], true, hop_hdrs, unframed_body, req_trailers,
        ) else {
            return false;
        }
    }
    let eff_body = if ctx.body_prechunked { unframed_body[..] } else { ctx.body[..] };
    let has_trailers = ctx.body_prechunked && req_trailers.entries.len > 0;
    let end_after_headers = eff_body.len == 0 && !has_trailers;

    var hdr_wire: u8[>..] = [];
    let ok_hdrs = if ctx.body_prechunked {
        http3::send_request_headers(
            slot.h3_conn, sid, ctx.current_method[..], current_url.scheme(), auth_buf[..],
            path_buf[..], hop_hdrs, end_after_headers, hdr_wire,
        )
    } else {
        http3::send_request_headers(
            slot.h3_conn, sid, ctx.current_method[..], current_url.scheme(), auth_buf[..],
            path_buf[..], ctx.headers, end_after_headers, hdr_wire,
        )
    };
    guard ok_hdrs && h3_ep_stream_write_all(slot, sid, hdr_wire[..], end_after_headers, deadline_ns) else {
        return false;
    }
    return h3_ep_send_body_and_trailers(slot, sid, eff_body, has_trailers, req_trailers, deadline_ns);
}

fn h3_ep_is_stream_complete(
    conn:         const http3::Connection&,
    sid:          u64,
    is_head:      bool,
    max_body_cap: i64,
) -> bool, bool {
    let s_idx, found = http3::find_stream_idx(conn, sid);
    guard found && s_idx >= 0 && s_idx < conn.streams.len else { return false, true; }
    let ent .= conn.streams[s_idx];
    if (ent.body_received_len as i64) > max_body_cap {
        return false, false;
    }
    let done_body = ent.fin_received || is_head ||
        (ent.headers_received && rfc::is_empty_body_status(ent.status_code));
    return ent.headers_received && done_body, true;
}

fn h3_ep_exchange_on_slot(
    session:     client::Session&,
    slot_idx:    i64,
    ctx:         RequestExecutionContext&,
    current_url: const url::Url&,
    deadline_ns: i64,
    resp:        http::Response&,
) -> bool {
    guard slot_idx >= 0 && slot_idx < g_h3_ep_pool.len &&
        g_h3_ep_pool[slot_idx].molt.phase == core::MoltPhase.Live else {
        return false;
    }
    let slot .= g_h3_ep_pool[slot_idx].value;
    let q_sid, ok_qs = quic::quic_endpoint_open_bidi_stream(slot.qep, slot.conn_id);
    let h_sid, ok_hs = http3::open_request_stream(slot.h3_conn);
    guard ok_qs && ok_hs && q_sid == h_sid else { return false; }

    let send_t0 = core::sim_now_ns();
    guard h3_ep_send_request_stream(slot, q_sid, ctx, current_url, deadline_ns) else { return false; }
    let send_done = core::sim_now_ns();
    ctx.timings.send_us = goose_core::add_sat_i64(
        ctx.timings.send_us, div_euclid(goose_core::sub_sat_i64(send_done, send_t0), 1000),
    );

    let max_body = if session.max_response_body_bytes > 0 {
        session.max_response_body_bytes
    } else {
        H3_QUIC_DEFAULT_MAX_BODY
    };
    let is_head = ctx.current_method[..] == "HEAD";
    var out_body: u8[>..] = [];
    loop {
        let _ = http3::drain_response_body(slot.h3_conn, q_sid, out_body);
        guard out_body.len <= max_body else { return false; }
        let done, ok_lim = h3_ep_is_stream_complete(slot.h3_conn, q_sid, is_head, max_body);
        guard ok_lim else { return false; }
        if done { break; }
        guard core::sim_now_ns() < deadline_ns else { return false; }
        guard h3_ep_step_io_into(slot, deadline_ns, q_sid, true, out_body, max_body) else { return false; }
    }

    let sc, ok_sc = http3::get_status_code(slot.h3_conn, q_sid);
    guard ok_sc else { return false; }
    let _ = http3::drain_response_body(slot.h3_conn, q_sid, out_body);
    guard out_body.len <= max_body else { return false; }

    ctx.timings.wait_us = goose_core::add_sat_i64(
        ctx.timings.wait_us,
        div_euclid(goose_core::sub_sat_i64(core::sim_now_ns(), send_done), 1000),
    );
    let _ = session.last_remote_ip.try_set(slot.peer_ip[..]);
    session.last_tls_used = true;
    let _ = session.last_tls_alpn.try_set("h3");
    slot.last_used_ns = core::sim_now_ns();
    populate_h3_response_from_stream(slot.h3_conn, q_sid, sc, current_url, ctx.headers, resp);
    resp.body.clear();
    resp.body.append(out_body[..]);
    return true;
}

// Begins an H3 QUIC endpoint dial or returns an already-pooled slot.
// Status: `1` = established, `0` = still handshaking at `race_deadline_ns`, `-1` = failed.
fn h3_begin_pooled_or_race(
    session:          client::Session&,
    current_url:      const url::Url&,
    origin_buf:       const u8[:],
    h3_ep:            const http::AltSvcEndpoint&,
    now_sec:          i64,
    hs_tmo_ms:        u32,
    race_deadline_ns: i64,
    isolation_hash:   u64 = 0,
) -> i64, i32 {
    guard !current_url.is_secure_scheme() ||
        (tls::quic_tls_backend_available(session.tls_backend) &&
         !is_h3_quic_blocked_by_ech(session, current_url.hostname(), now_sec)) else {
            return -1, -1;
        }
    let s_tag = ensure_h3_session_tag(session);
    let p_hash = h3_hash_session_tls_policy(session, current_url.hostname(), now_sec);
    let eff_iso = if isolation_hash != 0 {
        isolation_hash
    } else if session.creds.has_credentials {
        core::hash_combine_u64(
            3,
            core::hash_combine_u64(
                core::wyhash64(session.creds.username[..], 1),
                core::wyhash64(session.creds.password[..], 2),
            ),
        )
    } else {
        3
    };

    var chosen_ip: u8[..128] = [];
    let target_port, ok_ip = resolve_h3_target_ip(session, current_url, h3_ep, now_sec, chosen_ip);
    guard ok_ip else { return -1, -1; }

    let pooled_resolved = h3_ep_find_pooled_slot(
        s_tag, origin_buf, p_hash, target_port, eff_iso, chosen_ip[..],
    );
    if pooled_resolved >= 0 {
        return pooled_resolved, 1;
    }

    let slot_idx = h3_ep_open_and_dial_slot(
        session, current_url, origin_buf, chosen_ip[..], target_port, hs_tmo_ms, now_sec, eff_iso,
    );
    guard slot_idx >= 0 else { return -1, -1; }

    let now_ns = core::sim_now_ns();
    let hs_dl = goose_core::add_sat_i64(now_ns, goose_core::mul_sat_i64(hs_tmo_ms, 1000000));
    let step_dl = if race_deadline_ns > 0 { min(hs_dl, race_deadline_ns) } else { hs_dl };
    let est, failed = h3_ep_drive_handshake_until(slot_idx, step_dl);
    if est {
        return slot_idx, 1;
    }
    if failed || race_deadline_ns <= 0 || core::sim_now_ns() >= hs_dl {
        h3_ep_close_slot(slot_idx);
        return -1, -1;
    }
    return slot_idx, 0;
}

// Executes a live encrypted HTTP/3 over QUIC v1 + TLS 1.3 (RFC 9000/9001/9114) hop over pooled QuicEndpoint.
fn execute_encrypted_h3_quic_hop(
    session:     client::Session&,
    ctx:         RequestExecutionContext&,
    current_url: const url::Url&,
    chosen_ip:   const u8[:],
    target_port: u16,
    now_sec:     i64,
    resp:        http::Response&,
    origin_buf:  const u8[:] = "",
) -> bool {
    var eff_origin: u8[..280] = [];
    if origin_buf.len > 0 {
        guard eff_origin.try_set(origin_buf) else { return false; }
    } else {
        guard format_url_origin(current_url, eff_origin) else { return false; }
    }
    if current_url.is_secure_scheme() {
        guard !is_h3_quic_blocked_by_ech(session, current_url.hostname(), now_sec) else {
            return false;
        }
    }
    let eff_tmo = calc_effective_timeout_ms(session.timeout_ms, ctx.timeout_ms);
    let hs_tmo = calc_phase_timeout_ms(session.tls_handshake_timeout_ms, session.timeout_ms, ctx.timeout_ms);
    let s_tag = ensure_h3_session_tag(session);
    let p_hash = h3_hash_session_tls_policy(session, current_url.hostname(), now_sec);
    let iso_hash = h3_hash_isolation(session, ctx, current_url.hostname());

    var slot_idx = h3_ep_find_pooled_slot(
        s_tag, eff_origin[..], p_hash, target_port, iso_hash, chosen_ip,
    );
    if slot_idx < 0 {
        slot_idx = h3_ep_open_and_dial_slot(
            session, current_url, eff_origin[..], chosen_ip, target_port, hs_tmo, now_sec, iso_hash,
        );
        guard slot_idx >= 0 else { return false; }
        let hs_dl = goose_core::add_sat_i64(core::sim_now_ns(), goose_core::mul_sat_i64(hs_tmo, 1000000));
        let est, _ = h3_ep_drive_handshake_until(slot_idx, hs_dl);
        if !est {
            h3_ep_close_slot(slot_idx);
            return false;
        }
    }
    let req_dl = goose_core::add_sat_i64(core::sim_now_ns(), goose_core::mul_sat_i64(eff_tmo, 1000000));
    let ok_ex = h3_ep_exchange_on_slot(session, slot_idx, ctx, current_url, req_dl, resp);
    if !ok_ex {
        h3_ep_close_slot(slot_idx);
    }
    return ok_ex;
}

// Dispatches a live HTTP/3 UDP hop: encrypted pooled QuicEndpoint for `https://`,
// or cleartext HTTP/3 datagram framing for `http://` dev/test endpoints.
fn execute_live_h3_hop(
    session:     client::Session&,
    ctx:         RequestExecutionContext&,
    current_url: const url::Url&,
    origin_buf:  const u8[:],
    h3_ep:       const http::AltSvcEndpoint&,
    now_sec:     i64,
    resp:        http::Response&,
) -> bool {
    if current_url.is_secure_scheme() {
        guard tls::quic_tls_backend_available(session.tls_backend) &&
            !is_h3_quic_blocked_by_ech(session, current_url.hostname(), now_sec) else {
            return false;
        }
    }
    var chosen_ip: u8[..128] = [];
    let target_port, ok_ip = resolve_h3_target_ip(session, current_url, h3_ep, now_sec, chosen_ip);
    guard ok_ip else { return false; }

    if current_url.is_secure_scheme() {
        return execute_encrypted_h3_quic_hop(
            session, ctx, current_url, chosen_ip[..], target_port, now_sec, resp, origin_buf,
        );
    }
    return execute_cleartext_h3_datagram_hop(session, ctx, current_url, chosen_ip[..], target_port, resp);
}

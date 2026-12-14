// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Encrypted live HTTP/3 over QUIC v1 + TLS 1.3 client hop engine (RFC 9000, RFC 9001, RFC 9114).
namespace wing_client_internal;

import std;
import core;
import rfc.http;
import rfc.h3_quic;
import rfc.tls;
import http.response;
import http.headers;
import http.altsvc;
import net.internal;
import net.tcp;
import tls.types;
import tls.quic_handshake;
import quic.packet;
import quic.packet_internal;
import quic.AckFrame;
import quic.frames;
import quic.stream;
import quic.connection;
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
namespace net_internal = wing_net_internal;
namespace quic = wing_quic;
namespace quic_internal = wing_quic_internal;
namespace rfc = wing_rfc;
namespace tls = wing_tls;

// RFC 9000 Section 14.1: Initial Datagram Size - Client Initial datagrams MUST be at least 1200 bytes.
const H3_QUIC_MIN_INITIAL_DGRAM: i64 = 1200;

// Maximum STREAM frame payload bytes per 1-RTT packet to stay below the 1200-byte minimum PMTU.
const H3_QUIC_MAX_STREAM_CHUNK: i64 = 1150;

// Default per-response body cap (16 MiB) when `Session.max_response_body_bytes` is unset.
const H3_QUIC_DEFAULT_MAX_BODY: i64 = 16777216;

// Initial connection and stream flow-control receive window advertised in Transport Parameters.
const H3_QUIC_INITIAL_WINDOW: u64 = 1048576;

// Handshake PTO retransmission slice in milliseconds.
const H3_QUIC_PTO_SLICE_MS: i32 = 150;

// Maximum DATA slice fed per call to `http3::handle_stream_data` to stay within the 4 KiB staging buffer.
const H3_QUIC_DATA_SLICE_CAP: i64 = 2048;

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
    expected_addr:      core::IpAddr         = core::IpAddr { .. },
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
    let end_off = core::add_sat_u64(offset, data.len as u64);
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
    let avail = core::sub_sat_u64(st.bidi_rx.contig, st.bidi_rx.next_deliver);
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
        st.bidi_rx.next_deliver = core::add_sat_u64(st.bidi_rx.next_deliver, hdr.header_len);
        st.bidi_rx.data_rem = hdr.payload_len;
        st.bidi_rx.in_data_frame = true;
        return true;
    }
    let total = core::add_sat_u64(hdr.header_len, hdr.payload_len);
    let frame_end = core::add_sat_u64(st.bidi_rx.next_deliver, total);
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
    let max_wire = core::add_sat_u64(body_cap_u, 65536);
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
    let end_off = core::add_sat_u64(offset, data.len as u64);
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
            st.rx_data_consumed = core::add_sat_u64(st.rx_data_consumed, st.bidi_rx.contig - prev_contig);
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
        st.init_crypto_off = core::add_sat_u64(st.init_crypto_off, crypto_bytes.len as u64);
    }
    let hdr_overhead = 7 + st.conn.dcid.len + st.conn.scid.len + 1 + 2 + 2 + 16;
    let min_plain = H3_QUIC_MIN_INITIAL_DGRAM - hdr_overhead;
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

fn h3_quic_send_handshake(st: H3QuicHopState&, crypto_bytes: const u8[:], now_us: u64) -> bool {
    var plain: u8[..1200] = [];
    if st.hs_ack_needed && st.conn.handshake_space.recv_ranges.len > 0 {
        let ack, ok_a = quic::build_ack_frame(st.conn.handshake_space.recv_ranges, 0);
        if ok_a { let _ = quic::encode_ack_frame(ack, plain); }
        st.hs_ack_needed = false;
    }
    if crypto_bytes.len > 0 {
        guard quic::encode_crypto_frame(st.hs_crypto_off, crypto_bytes, plain) else { return false; }
        st.hs_crypto_off = core::add_sat_u64(st.hs_crypto_off, crypto_bytes.len as u64);
    }
    guard plain.len > 0 else { return true; }
    if plain.len < 4 {
        guard quic::encode_padding_frame(plain, (4 - plain.len) as u64) else { return false; }
    }
    var hhdr = quic::QuicHeader {
        header_type:   quic::QuicHeaderType.Handshake,
        version:       rfc::QUIC_VERSION_1,
        packet_number: st.next_hs_pn,
        ..
    };
    guard hhdr.dcid.try_set(st.conn.dcid[..]) && hhdr.scid.try_set(st.conn.scid[..]) else { return false; }
    var pkt: u8[..1500] = [];
    guard quic::seal_packet_tracked(st.conn.tx_handshake_space, hhdr, 2, plain[..], pkt) else { return false; }
    quic::record_sent(st.conn, quic::PnSpaceId.Handshake, st.next_hs_pn, pkt.len as u64, true, now_us);
    st.next_hs_pn += 1;
    let _ = st.last_hs_pkt.try_set(pkt[..]);
    // RFC 9001 Section 4.9.1: Discarding Initial Keys - Client MUST discard Initial keys on first Handshake TX.
    h3_quic_discard_initial_keys(st);
    return net::udp_sendto_dual(st.fd, pkt[..], st.dst_ip[..], st.dst_port) == (pkt.len as i32);
}

fn h3_quic_send_1rtt(
    st:            H3QuicHopState&,
    plain:         const u8[:],
    ack_eliciting: bool,
    now_us:        u64,
) -> bool {
    var pbuf: u8[..1400] = [];
    guard pbuf.try_append(plain) else { return false; }
    if pbuf.len < 4 {
        guard quic::encode_padding_frame(pbuf, (4 - pbuf.len) as u64) else { return false; }
    }
    var hdr = quic::QuicHeader {
        header_type:   quic::QuicHeaderType.OneRtt,
        packet_number: st.next_app_pn,
        ..
    };
    guard hdr.dcid.try_set(st.conn.dcid[..]) else { return false; }
    var pkt: u8[..1500] = [];
    guard quic::seal_packet_tracked(st.conn.tx_app_space, hdr, 2, pbuf[..], pkt) else { return false; }
    quic::record_sent(st.conn, quic::PnSpaceId.ApplicationData, st.next_app_pn, pkt.len as u64, ack_eliciting, now_us);
    st.next_app_pn += 1;
    return net::udp_sendto_dual(st.fd, pkt[..], st.dst_ip[..], st.dst_port) == (pkt.len as i32);
}

fn h3_quic_send_stream_bytes(
    st:        H3QuicHopState&,
    stream_id: u64,
    data:      const u8[:],
    fin:       bool,
    now_us:    u64,
) -> bool {
    if data.len == 0 {
        var plain: u8[..64] = [];
        let flags = quic::QuicStreamFlags { fin: fin, with_len: true, with_offset: false };
        guard quic::encode_stream_frame(stream_id, 0, "", plain, flags) else { return false; }
        return h3_quic_send_1rtt(st, plain[..], true, now_us);
    }
    var rest = data;
    while rest.len > 0 {
        let take = min(rest.len, H3_QUIC_MAX_STREAM_CHUNK);
        guard take > 0 && take <= rest.len else { return false; }
        let wire_off = data.len - rest.len;
        let is_last = take >= rest.len;
        var plain: u8[..1300] = [];
        let flags = quic::QuicStreamFlags { fin: is_last && fin, with_len: true, with_offset: wire_off > 0 };
        guard quic::encode_stream_frame(stream_id, wire_off as u64, rest[..take], plain, flags) else {
            return false;
        }
        guard h3_quic_send_1rtt(st, plain[..], true, now_us) else { return false; }
        rest = rest[take..];
    }
    return true;
}

fn h3_quic_flush_1rtt_acks(st: H3QuicHopState&, now_us: u64) {
    var plain: u8[..512] = [];
    var ack_el = false;
    if st.app_ack_needed && st.conn.app_space.recv_ranges.len > 0 {
        let ack, ok_a = quic::build_ack_frame(st.conn.app_space.recv_ranges, 0);
        if ok_a { let _ = quic::encode_ack_frame(ack, plain); }
        st.app_ack_needed = false;
    }
    let half_win = st.rx_data_window / 2;
    if st.rx_data_consumed >= half_win {
        st.rx_data_window = core::add_sat_u64(st.rx_data_window, H3_QUIC_INITIAL_WINDOW);
        st.rx_stream_window = core::add_sat_u64(st.rx_stream_window, H3_QUIC_INITIAL_WINDOW);
        let _ = quic::encode_max_data_frame(st.rx_data_window, plain);
        let _ = quic::encode_max_stream_data_frame(st.req_sid, st.rx_stream_window, plain);
        ack_el = true;
    }
    if plain.len > 0 {
        let _ = h3_quic_send_1rtt(st, plain[..], ack_el, now_us);
    }
}

fn h3_quic_send_close(st: H3QuicHopState&, now_us: u64) {
    guard st.tls_established && st.fd > 0 else { return; }
    var plain: u8[..64] = [];
    if quic::encode_connection_close_frame(0, 0, "", plain, true) {
        let _ = h3_quic_send_1rtt(st, plain[..], false, now_us);
    }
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
    let total_len = core::add_sat_i64(hdr.pn_offset, hdr.payload_length as i64);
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
        off = core::add_sat_i64(cur_off, skip_len);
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
    off = core::add_sat_i64(cur_off, consumed);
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

inline fn h3_quic_matches_peer(
    st:        const H3QuicHopState&,
    peer_ip:   const u8[:],
    peer_port: u16,
) -> bool {
    guard peer_port == st.dst_port && peer_ip.len > 0 else { return false; }
    let actual, ok_a = net::canonicalize_udp_peer_ip(peer_ip);
    return ok_a && core::ip_addr_equals(actual, st.expected_addr);
}

fn h3_quic_recv_dgram(st: H3QuicHopState&, rx_buf: u8[:], wait_ms: i32) -> i32 {
    var efds:      i64[4]  = [0; 4];
    var eud:       u64[4]  = [0; 4];
    var eev:       u32[4]  = [0; 4];
    var peer_ip:   u8[128] = [0; 128];
    var peer_len:  i32     = 0;
    var peer_port: u16     = 0;

    let ready = net_internal::epoll_wait_events_direct(st.ep, efds[..], eud[..], eev[..], max(wait_ms, 1));
    if ready <= 0 { return if ready == 0 { -2 } else { -1 }; }

    for _ in 16 {
        let got = net::udp_recvfrom_dual(st.fd, rx_buf, peer_ip[..], peer_len, peer_port);
        if got == -2 { return -2; }
        if got <= 0 { return -1; }
        if peer_len > 0 && peer_len <= 128 && h3_quic_matches_peer(st, peer_ip[..peer_len], peer_port) {
            return got;
        }
    }
    return -2;
}

fn h3_quic_retransmit_pto(st: const H3QuicHopState&) {
    if st.last_hs_pkt.len > 0 {
        let _ = net::udp_sendto_dual(st.fd, st.last_hs_pkt[..], st.dst_ip[..], st.dst_port);
    } else if st.last_init_pkt.len > 0 {
        let _ = net::udp_sendto_dual(st.fd, st.last_init_pkt[..], st.dst_ip[..], st.dst_port);
    }
}

inline fn h3_quic_slice_wait_ms(deadline_ns: i64, now_ns: i64) -> i32 {
    let rem_ms = core::sub_sat_i64(deadline_ns, now_ns) / 1000000;
    return min(max(rem_ms, 1), H3_QUIC_PTO_SLICE_MS) as i32;
}

fn h3_quic_run_handshake(
    st:          H3QuicHopState&,
    resp_buf:    u8[>..]&,
    out_body:    u8[>..]&,
    crypto_buf:  u8[>..]&,
    deadline_ns: i64,
) -> bool {
    var rx_buf: u8[2048] = [0; 2048];
    while !st.tls_established && !st.protocol_error && !st.peer_closed {
        let now_ns = clock_ns();
        guard now_ns < deadline_ns else { return false; }
        let got = h3_quic_recv_dgram(st, rx_buf[..], h3_quic_slice_wait_ms(deadline_ns, now_ns));
        let now_us = (clock_ns() / 1000) as u64;
        if got == -2 {
            h3_quic_retransmit_pto(st);
            continue;
        }
        guard got > 0 && got <= rx_buf.len else { return false; }
        guard h3_quic_feed_datagram(st, resp_buf, out_body, crypto_buf, rx_buf[..got], now_us) else {
            return false;
        }
        if st.hs_ack_needed && !st.tls_established {
            let _ = h3_quic_send_handshake(st, "", now_us);
        }
    }
    guard st.tls_established && !st.protocol_error && !st.peer_closed else { return false; }
    let neg_alpn = tls::quic_tls_client_negotiated_alpn(st.tls_cli);
    guard neg_alpn[..] == "h3" else { return false; }

    crypto_buf.clear();
    let _ = tls::quic_tls_client_drain_crypto(st.tls_cli, tls::QuicTlsLevel.Handshake, crypto_buf);
    let ok_fin = h3_quic_send_handshake(st, crypto_buf[..], (clock_ns() / 1000) as u64);
    h3_quic_discard_initial_keys(st);
    h3_quic_discard_handshake_keys(st);
    return ok_fin;
}

fn h3_quic_send_preambles_and_req(
    st:          H3QuicHopState&,
    ctx:         const RequestExecutionContext&,
    current_url: const core::Url&,
    crypto_buf:  u8[>..]&,
    now_us:      u64,
) -> bool {
    let u2, _, ok2 = quic::open_local_stream(st.conn.stream_table, false, 16384);
    let u6, _, ok6 = quic::open_local_stream(st.conn.stream_table, false, 16384);
    let u10, _, ok10 = quic::open_local_stream(st.conn.stream_table, false, 16384);
    guard ok2 && ok6 && ok10 else { return false; }

    var ctrl_pre: u8[..128] = [];
    var qenc_pre: u8[..16]  = [];
    var qdec_pre: u8[..16]  = [];
    guard http3::encode_client_preambles(st.h3_conn, ctrl_pre, qenc_pre, qdec_pre) else { return false; }
    guard h3_quic_send_stream_bytes(st, u2, ctrl_pre[..], false, now_us)
        && h3_quic_send_stream_bytes(st, u6, qenc_pre[..], false, now_us)
        && h3_quic_send_stream_bytes(st, u10, qdec_pre[..], false, now_us) else {
        return false;
    }

    let b0, _, ok_b0 = quic::open_local_stream(st.conn.stream_table, true, H3_QUIC_INITIAL_WINDOW);
    let sid, ok_s = http3::open_request_stream(st.h3_conn);
    guard ok_b0 && ok_s && b0 == sid else { return false; }
    st.req_sid = sid;
    st.bidi_rx.stream_id = sid;

    crypto_buf.clear();
    guard encode_h3_request(st.h3_conn, sid, ctx, current_url, crypto_buf) else { return false; }
    return h3_quic_send_stream_bytes(st, sid, crypto_buf[..], true, now_us);
}

fn h3_quic_send_request_and_recv(
    st:          H3QuicHopState&,
    ctx:         const RequestExecutionContext&,
    current_url: const core::Url&,
    resp_buf:    u8[>..]&,
    out_body:    u8[>..]&,
    crypto_buf:  u8[>..]&,
    deadline_ns: i64,
) -> bool {
    guard h3_quic_send_preambles_and_req(st, ctx, current_url, crypto_buf, (clock_ns() / 1000) as u64) else {
        return false;
    }

    var rx_buf: u8[2048] = [0; 2048];
    while !st.bidi_rx.delivered_fin && !st.protocol_error && !st.peer_closed {
        let now_ns = clock_ns();
        guard now_ns < deadline_ns else { return false; }
        let got = h3_quic_recv_dgram(st, rx_buf[..], h3_quic_slice_wait_ms(deadline_ns, now_ns));
        let cur_us = (clock_ns() / 1000) as u64;
        if got == -2 {
            h3_quic_flush_1rtt_acks(st, cur_us);
            continue;
        }
        guard got > 0 && got <= rx_buf.len else { return false; }
        guard h3_quic_feed_datagram(st, resp_buf, out_body, crypto_buf, rx_buf[..got], cur_us) else {
            return false;
        }
        h3_quic_flush_1rtt_acks(st, cur_us);
    }
    return st.bidi_rx.delivered_fin && !st.protocol_error;
}

fn h3_quic_open_udp_socket(st: H3QuicHopState&, chosen_ip: const u8[:], target_port: u16) -> bool {
    let clen = chosen_ip.len;
    let send_ip = if clen >= 2 && chosen_ip[0] == '[' && chosen_ip[clen - 1] == ']' {
        chosen_ip[1..clen - 1]
    } else {
        chosen_ip
    };
    let exp_addr, ok_exp = net::canonicalize_udp_peer_ip(send_ip);
    guard ok_exp && st.dst_ip.try_set(send_ip) else { return false; }
    st.dst_port = target_port;
    st.expected_addr = exp_addr;

    let flags: i32 = if core::contains_byte(send_ip, ':') { 2 } else { 0 };
    st.fd = net::udp_open_dual("", 0, flags);
    guard st.fd > 0 else { return false; }
    st.ep = net::epoll_create();
    return st.ep >= 0 && net::epoll_add(st.ep, st.fd, net::EPOLL_READ, 1);
}

// QUIC TLS 1.3 emits plaintext SNI in Initial ClientHello; block encrypted H3 whenever ECH applies.
fn is_h3_quic_blocked_by_ech(
    session:  const client::Session&,
    host_str: const u8[:],
    now_sec:  i64,
) -> bool {
    if session.enable_ech { return true; }
    return session.auto_ech_discovery &&
        has_fresh_cached_https_ech_flag(session.dns_cache, host_str, now_sec);
}

fn h3_quic_start_tls_handshake(
    st:          H3QuicHopState&,
    session:     const client::Session&,
    current_url: const core::Url&,
    tp_wire:     const u8[:],
    tls_tmo_ms:  u32,
    now_sec:     i64,
    crypto_buf:  u8[>..]&,
) -> bool {
    let host_str = current_url.hostname();
    guard !is_h3_quic_blocked_by_ech(session, host_str, now_sec) else { return false; }
    let host_is_hsts = session.enable_hsts && session.hsts.is_hsts_host(host_str, now_sec);
    let eff_insecure = session.insecure_skip_verify && !host_is_hsts;
    var tls_cfg = tls::ClientHandshakeConfig { .. };
    defer core::secure_zeroize_32(tls_cfg.client_priv_seed);
    let prep_err = prepare_pure_tls_client_config(
        session, host_str, "", eff_insecure, tls_tmo_ms, now_sec, tls_cfg, "h3",
    );
    guard http::ok(prep_err) else { return false; }

    st.tls_cli = tls::quic_tls_client_open_with_config(tls_cfg, "\x02h3", tp_wire);
    guard tls::quic_tls_client_start(st.tls_cli) == tls::QuicTlsStatus.Ok else { return false; }
    crypto_buf.clear();
    guard tls::quic_tls_client_drain_crypto(st.tls_cli, tls::QuicTlsLevel.Initial, crypto_buf) > 0 else {
        return false;
    }
    return h3_quic_send_initial(st, crypto_buf[..], (clock_ns() / 1000) as u64);
}

fn h3_quic_init_transport(
    st:          H3QuicHopState&,
    session:     const client::Session&,
    current_url: const core::Url&,
    chosen_ip:   const u8[:],
    target_port: u16,
    tls_tmo_ms:  u32,
    now_sec:     i64,
    crypto_buf:  u8[>..]&,
) -> bool {
    guard !is_h3_quic_blocked_by_ech(session, current_url.hostname(), now_sec) else { return false; }
    guard h3_quic_open_udp_socket(st, chosen_ip, target_port) else { return false; }
    var cids: u8[16] = [0; 16];
    guard core::csprng_fill(cids[..]) else { return false; }
    let odcid = cids[0..8];
    let scid = cids[8..16];
    st.conn = quic::new_client_connection(odcid, scid);
    guard quic::install_initial_keys(st.conn, odcid) else { return false; }

    var tp = quic::QuicTransportParams {
        max_idle_timeout:                    30000,
        max_udp_payload_size:                1500,
        initial_max_data:                    H3_QUIC_INITIAL_WINDOW,
        initial_max_stream_data_bidi_local:  H3_QUIC_INITIAL_WINDOW,
        initial_max_stream_data_bidi_remote: H3_QUIC_INITIAL_WINDOW,
        initial_max_stream_data_uni:         16384,
        initial_max_streams_bidi:            16,
        initial_max_streams_uni:             16,
        active_connection_id_limit:          4,
        ..
    };
    guard tp.initial_source_connection_id.try_set(scid) else { return false; }
    var tp_wire: u8[..256] = [];
    guard quic::encode_transport_params(tp, false, tp_wire) else { return false; }
    return h3_quic_start_tls_handshake(st, session, current_url, tp_wire[..], tls_tmo_ms, now_sec, crypto_buf);
}

// Executes a live encrypted HTTP/3 over QUIC v1 + TLS 1.3 (RFC 9000/9001/9114) hop over UDP.
fn execute_encrypted_h3_quic_hop(
    session:     client::Session&,
    ctx:         RequestExecutionContext&,
    current_url: const core::Url&,
    chosen_ip:   const u8[:],
    target_port: u16,
    now_sec:     i64,
    resp:        http::Response&,
) -> bool {
    let h3_settings = rfc::H3Settings { .. };
    var st = H3QuicHopState {
        h3_conn: http3::new_client_connection(h3_settings),
        max_body_cap: if session.max_response_body_bytes > 0 {
            session.max_response_body_bytes
        } else {
            H3_QUIC_DEFAULT_MAX_BODY
        },
        ..
    };
    defer {
        http3::close_connection(st.h3_conn);
        h3_quic_send_close(st, (clock_ns() / 1000) as u64);
        quic::zeroize_connection_secrets(st.conn);
        tls::quic_tls_client_close(st.tls_cli);
        if st.ep >= 0 { net::epoll_close(st.ep); }
        if st.fd > 0 { net::tcp_close(st.fd); }
    };

    let eff_tmo = calc_effective_timeout_ms(session.timeout_ms, ctx.timeout_ms);
    let hs_tmo = calc_phase_timeout_ms(session.tls_handshake_timeout_ms, session.timeout_ms, ctx.timeout_ms);
    let now_ns = clock_ns();
    let deadline_ns = core::add_sat_i64(now_ns, core::mul_sat_i64(eff_tmo, 1000000));
    let hs_deadline_ns = min(deadline_ns, core::add_sat_i64(now_ns, core::mul_sat_i64(hs_tmo, 1000000)));

    var resp_buf:   u8[>..] = [];
    var out_body:   u8[>..] = [];
    var crypto_buf: u8[>..] = [];

    guard h3_quic_init_transport(st, session, current_url, chosen_ip, target_port, hs_tmo, now_sec, crypto_buf) else {
        return false;
    }
    guard h3_quic_run_handshake(st, resp_buf, out_body, crypto_buf, hs_deadline_ns) else { return false; }
    guard h3_quic_send_request_and_recv(st, ctx, current_url, resp_buf, out_body, crypto_buf, deadline_ns) else {
        return false;
    }

    let sc, ok_sc = http3::get_status_code(st.h3_conn, st.req_sid);
    guard ok_sc else { return false; }
    let _ = http3::drain_response_body(st.h3_conn, st.req_sid, out_body);
    guard out_body.len <= st.max_body_cap else { return false; }

    populate_h3_response_from_stream(st.h3_conn, st.req_sid, sc, current_url, ctx.headers, resp);
    resp.body.clear();
    resp.body.append(out_body[..]);
    return true;
}

// Dispatches a live HTTP/3 UDP hop: encrypted QUIC v1 + TLS 1.3 for `https://`,
// or cleartext HTTP/3 datagram framing for `http://` dev/test endpoints.
fn execute_live_h3_hop(
    session:     client::Session&,
    ctx:         RequestExecutionContext&,
    current_url: const core::Url&,
    origin_buf:  const u8[:],
    h3_ep:       const http::AltSvcEndpoint&,
    now_sec:     i64,
    resp:        http::Response&,
) -> bool {
    if current_url.is_secure_scheme() {
        guard session.tls_backend != tls::TlsBackendKind.SystemOnly &&
            !is_h3_quic_blocked_by_ech(session, current_url.hostname(), now_sec) else {
            return false;
        }
    }
    var chosen_ip: u8[..128] = [];
    let target_port, ok_ip = resolve_h3_target_ip(session, current_url, h3_ep, now_sec, chosen_ip);
    guard ok_ip else { return false; }

    if current_url.is_secure_scheme() {
        return execute_encrypted_h3_quic_hop(session, ctx, current_url, chosen_ip[..], target_port, now_sec, resp);
    }
    return execute_cleartext_h3_datagram_hop(session, ctx, current_url, chosen_ip[..], target_port, resp);
}

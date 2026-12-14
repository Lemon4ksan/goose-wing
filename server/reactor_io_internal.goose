// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal reactor socket/kTLS/TLS ingress reads, H1/H2 dispatch, TLS unsealing, and readiness event loops.
namespace wing_server_internal;

import std;
import slice_pool;
import core;
import rfc.http;
import rfc.h3_quic;
import http.headers;
import http.request;
import http.response;
import net.tcp;
import net.udp;
import net.transport;
import net.poller;
import net.accel;
import net.proxy_protocol;
import net.proxy_protocol_internal;
import net.io_host;
import net.driver;
import tls.session;
import tls.handshake;
import tls.backend;
import tls.server_handshake;
import quic.packet;
import quic.frames;
import quic.connection;
import http3.types;
import http3.framing;
import http3.connection;
import wire.pipeline;
import .router;
import .router_internal;
import .router_l0_internal;
import .pool;
import .pipeline;
import .pipeline_internal;
import .h1_codec;
import .h1_codec_internal;
import .h1_serialize_internal;
import .h2_mux_types_internal;
import .h2_mux_frames_internal;
import .h2_mux_streams_internal;
import .soa_timer;
import .internal;
import .cork;
import .sni;
import .server;
import .server_h1_internal;
import .server_fast_l0_internal;
import .server_transport_internal;
import .reactor;
import .async_reactor;
import .reactor_conn_internal;

namespace core = wing_core;
namespace net = wing_net;
namespace net_internal = wing_net_internal;
namespace rfc = wing_rfc;
namespace server = wing_server;
namespace server_internal = wing_server_internal;
namespace tls = wing_tls;

var g_proxy_verified_gen:  u32[65536] = [0; 65536];
var g_proxy_verified_conn: i64[65536] = [-1; 65536];
var g_proxy_verified_hash: u64[65536] = [0; 65536];

inline fn clear_slot_proxy_verified(slot: i64) {
    guard slot >= 0 && slot < g_proxy_verified_gen.len && slot < g_proxy_verified_conn.len
        && slot < g_proxy_verified_hash.len else {
        return;
    }
    g_proxy_verified_gen[slot] = 0;
    g_proxy_verified_conn[slot] = -1;
    g_proxy_verified_hash[slot] = 0;
}

inline fn is_slot_proxy_verified(table: const server::SoAConnTable&, slot: i64, conn: i64) -> bool {
    guard slot >= 0 && slot < g_proxy_verified_gen.len && slot < g_proxy_verified_conn.len
        && slot < g_proxy_verified_hash.len && slot < table.generations.len
        && slot < table.peer_ip_hashes.len else {
        return false;
    }
    let cur_gen = table.generations[slot];
    return cur_gen != 0
        && g_proxy_verified_gen[slot] == cur_gen
        && g_proxy_verified_conn[slot] == conn
        && g_proxy_verified_hash[slot] == table.peer_ip_hashes[slot];
}

inline fn mark_slot_proxy_verified(table: const server::SoAConnTable&, slot: i64, conn: i64) {
    guard slot >= 0 && slot < g_proxy_verified_gen.len && slot < g_proxy_verified_conn.len
        && slot < g_proxy_verified_hash.len && slot < table.generations.len
        && slot < table.peer_ip_hashes.len else {
        return;
    }
    g_proxy_verified_gen[slot] = table.generations[slot];
    g_proxy_verified_conn[slot] = conn;
    g_proxy_verified_hash[slot] = table.peer_ip_hashes[slot];
}

// Tracks remaining TX bytes per io_uring slot alongside `net::reactor_submit_accel_tx`.
inline fn reactor_submit_slot_accel_tx(slot: i64, conn: i64, wire: const u8[:]) -> bool {
    guard slot >= 0 && slot < net::REACTOR_ACCEL_SLOTS
        && slot < g_uring_tx_rem_len.len && slot < g_uring_tx_gen.len else {
        return net::reactor_submit_accel_tx(server::g_reactor_accel, slot, conn, wire);
    }
    let gen = server::g_reactor_accel.slot_gen[slot];
    let is_uring = server::g_reactor_accel.mode == net::ReactorAccelMode.IoUring
        && server::g_reactor_accel.uring_fd >= 0;
    let was_inflight = server::g_reactor_accel.slot_tx_inflight[slot];
    let ok = net::reactor_submit_accel_tx(server::g_reactor_accel, slot, conn, wire);
    guard ok && is_uring else { return ok; }
    if server::g_reactor_accel.slot_tx_inflight[slot] {
        if was_inflight && g_uring_tx_gen[slot] == gen {
            g_uring_tx_rem_len[slot] = core::add_sat_i64(g_uring_tx_rem_len[slot], wire.len);
        } else {
            g_uring_tx_gen[slot] = gen;
            g_uring_tx_rem_len[slot] = wire.len;
        }
    } else {
        g_uring_tx_rem_len[slot] = 0;
        g_uring_tx_gen[slot] = 0;
    }
    return true;
}

struct SmartNicKtlsSender {
    _unused: u8 = 0,
}

inline fn ktls_send_record(
    _sender:     SmartNicKtlsSender&,
    conn:        i64,
    wire:        const u8[:],
    record_type: u8,
) -> i32 {
    return net_internal::smartnic_send_record(conn, wire, record_type);
}

// Drains all application record bytes through kTLS `sender`, retrying `EAGAIN` (-2).
inline fn reactor_drain_ktls_wire<KtlsSender>(
    sender: KtlsSender&,
    conn:   i64,
    wire:   const u8[:],
) -> bool {
    var sent_total: i64 = 0;
    var retries:    i32 = 0;
    let wire_len = wire.len;
    while sent_total < wire_len {
        guard sent_total >= 0 && sent_total < wire.len else { break; }
        let sent = sender.ktls_send_record(
            conn, wire[sent_total..], rfc::TLS_CONTENT_APPLICATION_DATA,
        );
        if sent > 0 {
            let chunk_sent = min(sent as i64, wire.len - sent_total);
            sent_total += chunk_sent;
            retries = 0;
            continue;
        }
        guard sent == -2 && retries < 2000 else { return false; }
        retries += 1;
        if retries > 512 {
            sleep_ms(1);
        }
    }
    return true;
}

const REACTOR_TLS_HS_WAIT_SNI: i16 = -2;

// Drains up to 4 turns of non-blocking TCP ingress into chunk buffer.
// Returns (any_recvd, is_closed).
fn reactor_read_bounded_turns(conn: i64, chunk: ReactorIngressBuf&) -> bool, bool {
    let cap = min(REACTOR_INGRESS_CAP, chunk.bytes.len);
    guard cap > 0 else { return false, false; }
    var any_recvd = false;
    for _ in 4 {
        let offset = chunk.len;
        guard offset >= 0 && offset < cap && cap <= chunk.bytes.len else { break; }
        let recvd: i64 = net::tcp_recv_nonblocking_slice(conn, chunk.bytes[offset..cap]);
        if recvd <= 0 {
            let closed = recvd == 0 || recvd == -1;
            return any_recvd || (closed && chunk.len > 0), closed && !any_recvd;
        }
        chunk.len = min(offset + recvd, cap);
        any_recvd = true;
        if chunk.len < cap { break; }
    }
    return any_recvd, false;
}

// Restores buffered leftover bytes into active chunk and frees the pooled slice immediately.
fn reactor_load_leftover(
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot:          i64,
    chunk:         ReactorIngressBuf&,
) {
    guard slot >= 0 && slot < table.leftover_lens.len && slot < table.leftover_offs.len else { return; }
    let prev_len = table.leftover_lens[slot] as i64;
    let prev_off = table.leftover_offs[slot];
    let end_off = prev_off + prev_len;
    guard prev_len > 0 && prev_len <= REACTOR_LEFTOVER_CAP && prev_len <= chunk.bytes.len &&
        prev_off >= 0 && prev_off <= end_off && end_off <= leftover_pool.items.len else {
        table.leftover_lens[slot] = 0;
        table.leftover_offs[slot] = -1;
        return;
    }
    core::copy_bytes_fast(chunk.bytes[..], 0, leftover_pool.items[prev_off..end_off]);
    chunk.len = prev_len;
    reactor_free_slot_leftover(table, leftover_pool, slot);
}

// Leases exact byte length from `slice_pool<u8>` to carry unconsumed wire bytes across turns.
fn reactor_save_leftover(
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot:          i64,
    rem:           const u8[:],
) -> bool {
    guard is_valid_slot(table, slot) && rem.len <= REACTOR_LEFTOVER_CAP else { return false; }
    reactor_free_slot_leftover(table, leftover_pool, slot);
    guard rem.len > 0 else { return true; }
    let leased = leftover_pool.realloc_slice(leftover_pool.items[0..0], rem.len);
    if leased.len >= rem.len {
        core::copy_bytes_fast(leased, 0, rem);
    }
    let off = leftover_pool.items.range_index(leased, "reactor_save_leftover: invalid pool slice");
    guard slot >= 0 && slot < table.leftover_offs.len && slot < table.leftover_lens.len else { return false; }
    table.leftover_offs[slot] = off;
    table.leftover_lens[slot] = rem.len as u16;
    server::g_default_reactor.leftover_leased_bytes += rem.len;
    server::g_default_reactor.leftover_leased_slots += 1;
    server::g_default_reactor.leftover_pool_hwm = leftover_pool.items.len;
    return true;
}

// Maximum TLS 1.3 plaintext payload whose sealed records (2 * 22B overhead) fit in `REACTOR_URING_TX_BUF_SIZE`.
const REACTOR_URING_TLS_SINGLE_BATCH_MAX: i64 = 32600;

inline fn reactor_seal_and_send_tls_chunk(
    tls_slot: u16,
    slot:     i64,
    conn:     i64,
    chunk:    const u8[:],
    use_cork: bool,
    seal_buf: u8[..65536]&,
) -> bool {
    seal_buf.clear();
    guard tls::cipher_slot_seal_app_data(tls_slot, chunk, seal_buf) else { return false; }
    return if use_cork {
        net::reactor_drain_cork_wire(conn, seal_buf[..])
    } else {
        reactor_submit_slot_accel_tx(slot, conn, seal_buf[..])
    };
}

fn reactor_send_accel_tls_wire(
    table: const server::SoAConnTable&,
    slot:  i64,
    conn:  i64,
    wire:  const u8[:],
) -> bool {
    guard slot >= 0 && slot < table.tls_slots.len && slot < net::REACTOR_ACCEL_SLOTS else { return false; }
    let tls_slot = table.tls_slots[slot];
    let seal_buf .= reactor_tls_seal_scratch();
    let is_uring = server::g_reactor_accel.mode == net::ReactorAccelMode.IoUring &&
        server::g_reactor_accel.uring_fd >= 0;
    if is_uring && wire.len <= REACTOR_URING_TLS_SINGLE_BATCH_MAX {
        return reactor_seal_and_send_tls_chunk(tls_slot, slot, conn, wire, false, seal_buf);
    }
    if is_uring && (server::g_reactor_accel.slot_tx_inflight[slot] ||
        server::g_reactor_accel.slot_tx_notif_pending[slot]) {
        return false;
    }
    let n_chunks = (wire.len + 16383) >> 14;
    for i in n_chunks {
        let u_i = i as u64;
        let off = (u_i << 14) as i64;
        let end = min(((u_i + 1) << 14) as i64, wire.len);
        guard off >= 0 && off <= end &&
            reactor_seal_and_send_tls_chunk(tls_slot, slot, conn, wire[off..end], is_uring, seal_buf) else {
            return false;
        }
    }
    return true;
}

fn reactor_send_slot_wire<KtlsSender>(
    sender: KtlsSender&,
    table:  const server::SoAConnTable&,
    slot:   i64,
    conn:   i64,
    wire:   const u8[:],
) -> bool {
    guard slot >= 0 else { return false; }
    let has_tls = slot < table.has_tls.len && slot < table.tls_slots.len &&
        table.has_tls[slot] && table.tls_slots[slot] != 0xFFFF;
    if slot < net::REACTOR_ACCEL_SLOTS {
        if server::g_reactor_accel.slot_ktls_rx[slot] {
            return reactor_drain_ktls_wire(sender, conn, wire);
        }
        if server::g_reactor_accel.slot_accel[slot] {
            if has_tls {
                return reactor_send_accel_tls_wire(table, slot, conn, wire);
            }
            return reactor_submit_slot_accel_tx(slot, conn, wire);
        }
    }
    if has_tls {
        let tr = table.slot_transport(slot);
        return tr.send(wire) > 0;
    }
    return net::reactor_drain_cork_wire(conn, wire);
}

fn reactor_send_slot_wire(table: const server::SoAConnTable&, slot: i64, conn: i64, wire: const u8[:]) -> bool {
    var sender = SmartNicKtlsSender {};
    return reactor_send_slot_wire(sender, table, slot, conn, wire);
}

inline fn reactor_slot_sni_view(table: const server::SoAConnTable&, slot: i64) -> const u8[:] {
    guard slot >= 0 && slot < table.tls_snis.len else { return ""; }
    let sni .= table.tls_snis[slot];
    let n = sni.len;
    guard n > 0 && n <= sni.len else { return ""; }
    return sni[0..n];
}

fn reactor_handle_h2_ingress<Stage>(
    server:        server::HttpServer&,
    conn:          i64,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot:          i64,
    now_ns:        u64,
    chunk:         ReactorIngressBuf&,
    cork_wire:     u8[>..]&,
    stage:         Stage&,
) -> bool {
    guard slot >= 0 && chunk.len >= 0 && chunk.len <= chunk.bytes.len else { return false; }
    let now_ms = div_euclid(now_ns, 1000000);
    cork_wire.clear();
    if server.trust_proxy_headers {
        server.pipeline.trust_proxy_headers = true;
    }
    let h2_idx = table.ensure_h2_session(slot, server.pipeline, server.server_name[..], now_ms);
    guard h2_idx >= 0 && h2_idx < server::g_default_reactor.h2_sessions.len else { return false; }
    let sess .= server::g_default_reactor.h2_sessions[h2_idx];
    if sess.tls_sni.len == 0 {
        let sni = reactor_slot_sni_view(table, slot);
        if sni.len > 0 { let _ = sess.tls_sni.try_set(sni); }
    }
    let peer_ip_slice = reactor_resolve_slot_peer_ip(table, slot, conn);
    let chunk_len = chunk.len;
    guard chunk_len >= 0 && chunk_len <= chunk.bytes.len else { return false; }
    let raw = chunk.bytes[..chunk_len];
    let consumed_h2, ok_h2 = server_internal::handle_h2_server_ingress(
        sess, server.pipeline, server.timer, peer_ip_slice, raw, now_ms, cork_wire, stage,
    );
    if cork_wire.len > 0 && !reactor_send_slot_wire(table, slot, conn, cork_wire[..]) {
        return false;
    }
    guard ok_h2 else { return false; }
    server.requests_processed += 1;
    if consumed_h2 >= 0 && consumed_h2 < raw.len {
        return reactor_save_leftover(table, leftover_pool, slot, raw[consumed_h2..]);
    }
    return true;
}

inline fn reactor_close_and_inc(
    server:        server::HttpServer&,
    epfd:          i64,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot:          i64,
    slot_pool:     ReactorSlotPool&,
    total_served:  i64&,
) {
    clear_slot_proxy_verified(slot);
    reactor_cleanup_slot(epfd, table, leftover_pool, slot, slot_pool, server.pipeline);
    total_served = core::add_sat_i64(total_served, 1);
}

inline fn reactor_request_slot_close(
    server:        server::HttpServer&,
    epfd:          i64,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot:          i64,
    slot_pool:     ReactorSlotPool&,
    total_served:  i64&,
) {
    if slot >= 0 && slot < net::REACTOR_ACCEL_SLOTS && server::g_reactor_accel.slot_tx_inflight[slot] {
        server::g_reactor_accel.slot_close_after_tx[slot] = true;
        if slot < table.half_close_deadlines_ms.len &&
            server.half_close_timeout_ms > 0 &&
            table.half_close_deadlines_ms[slot] == 0 {
            let now_ms = (core::monotonic_now().as_nanos() / 1000000) as i64;
            table.half_close_deadlines_ms[slot] = core::add_sat_i64(now_ms, server.half_close_timeout_ms);
        }
        return;
    }
    reactor_close_and_inc(server, epfd, table, leftover_pool, slot, slot_pool, total_served);
}

fn reactor_read_ktls_slot(conn: i64, chunk: ReactorIngressBuf&) -> bool, bool {
    let start = chunk.len;
    guard start >= 0 && start < REACTOR_INGRESS_CAP && REACTOR_INGRESS_CAP <= chunk.bytes.len else {
        return false, false;
    }
    let recvd, rtype = net_internal::smartnic_recv_record(conn, chunk.bytes[start..REACTOR_INGRESS_CAP]);
    let added, any_recvd, should_close = classify_ktls_recv_turn(
        recvd, rtype, chunk.bytes[start..REACTOR_INGRESS_CAP], start,
    );
    if added > 0 {
        chunk.len = min(start + added, REACTOR_INGRESS_CAP);
    }
    return any_recvd, should_close;
}

fn reactor_read_slot_turns(
    table: const server::SoAConnTable&,
    slot:  i64,
    conn:  i64,
    chunk: ReactorIngressBuf&,
) -> bool, bool {
    let _ = table;
    if slot >= 0 && slot < net::REACTOR_ACCEL_SLOTS && server::g_reactor_accel.slot_ktls_rx[slot] {
        return reactor_read_ktls_slot(conn, chunk);
    }
    return reactor_read_bounded_turns(conn, chunk);
}

fn reactor_select_slot_peer_ip(
    server: const server::HttpServer&,
    table:  server::SoAConnTable&,
    slot:   i64,
    conn:   i64,
) -> const u8[:] {
    if server.pipeline.enable_rate_limiter || server.trust_proxy_headers
        || server.pipeline.trust_proxy_headers || server.accept_proxy_protocol {
        return reactor_resolve_slot_peer_ip(table, slot, conn);
    }
    return "0.0.0.0";
}

inline fn is_partial_proxy_preface(raw: const u8[:], max_len: i64) -> bool {
    guard raw.len > 0 else { return false; }
    if raw.len < 6 && net_internal::PROXY_V1_PREFIX[..raw.len] == raw {
        return true;
    }
    if raw.len < 12 && net_internal::PROXY_V2_PREAMBLE[..raw.len] == raw {
        return true;
    }
    let ver = net::detect_proxy_protocol(raw);
    if ver == net::ProxyProtocolVersion.V1 {
        return raw.len < 108 && !raw.contains_byte('\r') && !raw.contains_byte('\n');
    }
    if ver == net::ProxyProtocolVersion.V2 {
        if raw.len < 16 { return true; }
        let v2_total = core::add_sat_i64(16, core::read_be_u16(raw, 14));
        return v2_total <= max_len && raw.len < v2_total;
    }
    return false;
}

inline fn reject_slot_proxy_preface(
    server:        server::HttpServer&,
    epfd:          i64,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot:          i64,
    conn:          i64,
    slot_pool:     ReactorSlotPool&,
    cork_wire:     u8[>..]&,
    total_served:  i64&,
) {
    cork_wire.clear();
    server::serialize_bad_request_error(
        server.server_name[..], cork_wire, resolve_server_header_policy(server),
    );
    if cork_wire.len > 0 && !reactor_send_slot_wire(table, slot, conn, cork_wire[..]) {
        reactor_close_and_inc(server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    reactor_request_slot_close(server, epfd, table, leftover_pool, slot, slot_pool, total_served);
}

inline fn reactor_shift_chunk_prefix(chunk: ReactorIngressBuf&, slen: i64, stripped: const u8[:]) {
    guard slen > 0 && slen <= chunk.bytes.len else { return; }
    let dst = chunk.bytes[..slen];
    let n = min(dst.len, stripped.len);
    for i in n {
        dst[i] = stripped[i];
    }
    chunk.len = slen;
}

// Verifies peer trust and strips the mandatory PROXY protocol v1/v2 header once per connection.
fn reactor_ensure_slot_proxy_verified(
    server:        server::HttpServer&,
    epfd:          i64,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot:          i64,
    conn:          i64,
    slot_pool:     ReactorSlotPool&,
    now_ms:        i64,
    chunk:         ReactorIngressBuf&,
    cork_wire:     u8[>..]&,
    total_served:  i64&,
) -> bool {
    guard slot >= 0 && slot < table.generations.len
        && chunk.len >= 0 && chunk.len <= chunk.bytes.len else {
        return false;
    }
    if table.generations[slot] == 0 {
        table.generations[slot] = 1;
    }
    if is_slot_proxy_verified(table, slot, conn) {
        return true;
    }
    let peer_ip = reactor_resolve_slot_peer_ip(table, slot, conn);
    guard server::is_trusted_proxy_protocol_peer(server, peer_ip) else {
        reject_slot_proxy_preface(
            server, epfd, table, leftover_pool, slot, conn, slot_pool, cork_wire, total_served,
        );
        return false;
    }
    let clen = chunk.len;
    guard clen >= 0 && clen <= chunk.bytes.len else { return false; }
    let raw = chunk.bytes[..clen];
    if is_partial_proxy_preface(raw, chunk.bytes.len) {
        arm_slot_phase_deadline(table, slot, now_ms, server.read_header_timeout_ms);
        if !reactor_save_leftover(table, leftover_pool, slot, raw) {
            reactor_request_slot_close(server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        }
        return false;
    }
    var proxy_hdr = net::ProxyHeader { .. };
    let stripped, ok_pp = net::detect_and_strip_proxy_header(raw, proxy_hdr);
    guard ok_pp else {
        reject_slot_proxy_preface(
            server, epfd, table, leftover_pool, slot, conn, slot_pool, cork_wire, total_served,
        );
        return false;
    }
    if proxy_hdr.src_ip_str.len > 0 {
        table.soa_table_set_peer_ip(slot, proxy_hdr.src_ip_str[..]);
    }
    mark_slot_proxy_verified(table, slot, conn);
    let slen = stripped.len;
    if slen == 0 {
        chunk.len = 0;
        arm_slot_phase_deadline(table, slot, now_ms, server.read_header_timeout_ms);
        return false;
    }
    guard slen > 0 && slen <= chunk.bytes.len else {
        reactor_request_slot_close(server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return false;
    }
    reactor_shift_chunk_prefix(chunk, slen, stripped);
    return true;
}

fn dispatch_slot_h1_stream<Stage>(
    server:    server::HttpServer&,
    client_ip: const u8[:],
    raw:       const u8[:],
    now_ns:    u64,
    cork_wire: u8[>..]&,
    stage:     Stage&,
    tls_sni:   const u8[:],
) -> i64, i64, bool, bool {
    if server.accept_proxy_protocol {
        server::g_h1_parse_cache.enabled = server.enable_header_memoization;
        if server.trust_proxy_headers {
            server.pipeline.trust_proxy_headers = true;
        }
        cork_wire.clear();
        return server::handle_wire_pipelined_stream_inner(
            server, client_ip, raw, now_ns, cork_wire, stage, tls_sni,
        );
    }
    return server::handle_connection_wire_pipelined_stream(
        server, client_ip, raw, now_ns, cork_wire, stage, tls_sni,
    );
}

fn reactor_dispatch_h1_slot_turn<Stage>(
    server:        server::HttpServer&,
    epfd:          i64,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot:          i64,
    conn:          i64,
    slot_pool:     ReactorSlotPool&,
    now_ns:        u64,
    now_ms:        i64,
    raw:           const u8[:],
    cork_wire:     u8[>..]&,
    total_served:  i64&,
    stage:         Stage&,
) {
    let client_ip_slice = reactor_select_slot_peer_ip(server, table, slot, conn);
    let slot_sni = reactor_slot_sni_view(table, slot);
    cork_wire.clear();
    let handled, consumed, ok, wants_close = dispatch_slot_h1_stream(
        server, client_ip_slice, raw, now_ns, cork_wire, stage, slot_sni,
    );
    if cork_wire.len > 0 && !reactor_send_slot_wire(table, slot, conn, cork_wire[..]) {
        reactor_close_and_inc(server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    if !ok || wants_close {
        reactor_request_slot_close(server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    if handled > 0 {
        clear_slot_phase_deadline(table, slot);
    }
    if consumed >= 0 && consumed < raw.len {
        arm_slot_phase_deadline(table, slot, now_ms, server.read_header_timeout_ms);
        if !reactor_save_leftover(table, leftover_pool, slot, raw[consumed..]) {
            reactor_request_slot_close(server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        }
    }
}

fn reactor_process_slot_plaintext<Stage>(
    server:        server::HttpServer&,
    epfd:          i64,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot:          i64,
    conn:          i64,
    slot_pool:     ReactorSlotPool&,
    now_ns:        u64,
    chunk:         ReactorIngressBuf&,
    cork_wire:     u8[>..]&,
    total_served:  i64&,
    stage:         Stage&,
) {
    guard slot >= 0 && slot < table.is_h2.len && chunk.len >= 0 && chunk.len <= chunk.bytes.len else {
        reactor_request_slot_close(server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    let now_ms = (now_ns / 1000000) as i64;
    let is_tls_slot = slot < table.has_tls.len && table.has_tls[slot];
    if server.accept_proxy_protocol && !is_tls_slot {
        guard reactor_ensure_slot_proxy_verified(
            server, epfd, table, leftover_pool, slot, conn, slot_pool, now_ms, chunk, cork_wire, total_served,
        ) else {
            return;
        }
    }
    let chunk_len = chunk.len;
    guard slot >= 0 && slot < table.is_h2.len && chunk_len >= 0 && chunk_len <= chunk.bytes.len else {
        reactor_request_slot_close(server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    let raw = chunk.bytes[..chunk_len];
    if table.is_h2[slot] || server::is_h2_client_preface(raw) {
        clear_slot_phase_deadline(table, slot);
        if !reactor_handle_h2_ingress(server, conn, table, leftover_pool, slot, now_ns, chunk, cork_wire, stage) {
            reactor_request_slot_close(server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        }
        return;
    }
    if server::is_partial_h2_client_preface(raw) {
        arm_slot_phase_deadline(table, slot, now_ms, server.read_header_timeout_ms);
        if !reactor_save_leftover(table, leftover_pool, slot, raw) {
            reactor_request_slot_close(server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        }
        return;
    }
    reactor_dispatch_h1_slot_turn(
        server, epfd, table, leftover_pool, slot, conn, slot_pool, now_ns, now_ms, raw, cork_wire, total_served, stage,
    );
}

fn reactor_handle_nonblocking_tls_ingress<Stage>(
    server:        server::HttpServer&,
    epfd:          i64,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot:          i64,
    conn:          i64,
    slot_pool:     ReactorSlotPool&,
    now_ns:        u64,
    chunk:         ReactorIngressBuf&,
    cork_wire:     u8[>..]&,
    total_served:  i64&,
    stage:         Stage&,
) {
    let rx_tmp .= reactor_tls_rx_scratch();
    let recvd: i64 = net::tcp_recv_nonblocking_slice(conn, rx_tmp[..]);
    if recvd > 0 {
        let rx_n = min(recvd, rx_tmp.len);
        reactor_unseal_completed_tls_rx(
            server, epfd, table, leftover_pool, slot, conn, rx_tmp[..rx_n],
            slot_pool, now_ns, chunk, cork_wire, total_served, stage,
        );
        return;
    }
    if chunk.len > 0 {
        reactor_process_slot_plaintext(
            server, epfd, table, leftover_pool, slot, conn, slot_pool,
            now_ns, chunk, cork_wire, total_served, stage,
        );
    }
    if (recvd == 0 || recvd == -1) && is_active_slot(table, slot) {
        reactor_close_and_inc(server, epfd, table, leftover_pool, slot, slot_pool, total_served);
    }
}

inline fn calc_tls_hs_chunk_end(hs_state: i16, prev_ct: i64, start_off: i64, total_n: i64) -> i64, bool {
    let cap_lim = if hs_state == REACTOR_TLS_HS_WAIT_SNI { net::REACTOR_TLS_CT_CAP } else { 32768 };
    let step_cap = min(core::sub_sat_i64(cap_lim, prev_ct), 16384);
    guard step_cap > 0 else { return 0, false; }
    let take = min(core::sub_sat_i64(total_n, start_off), step_cap);
    let end_off = core::add_sat_i64(start_off, take);
    return end_off, take > 0 && end_off <= total_n;
}

inline fn is_slot_closing_after_tx(slot: i64) -> bool {
    return slot >= 0 && slot < net::REACTOR_ACCEL_SLOTS && server::g_reactor_accel.slot_close_after_tx[slot];
}

fn reactor_step_tls_hs_chunk<Stage>(
    server:        server::HttpServer&,
    epfd:          i64,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot:          i64,
    conn:          i64,
    hs_stage:      const u8[65536]&,
    rx_len:        i64,
    off:           i64&,
    tls_config:    const tls::ServerHandshakeConfig&,
    slot_pool:     ReactorSlotPool&,
    now_ns:        u64,
    chunk:         ReactorIngressBuf&,
    cork_wire:     u8[>..]&,
    total_served:  i64&,
    stage:         Stage&,
) -> bool {
    guard slot >= 0 && slot < table.fds.len && table.fds[slot] == conn &&
        !is_slot_closing_after_tx(slot) && slot < table.tls_hs_map.len else {
        return false;
    }
    let start_off = off;
    let total_n = rx_len;
    guard start_off >= 0 && start_off < total_n && total_n <= hs_stage.len else { return false; }
    let hs_state = table.tls_hs_map[slot];
    if hs_state == -1 {
        if slot < table.has_tls.len && table.has_tls[slot] {
            chunk.len = 0;
            reactor_load_leftover(table, leftover_pool, slot, chunk);
            reactor_unseal_completed_tls_rx(
                server, epfd, table, leftover_pool, slot, conn, hs_stage[start_off..total_n],
                slot_pool, now_ns, chunk, cork_wire, total_served, stage,
            );
        }
        return false;
    }
    let prev_ct = if slot < table.tls_ct_lens.len { table.tls_ct_lens[slot] as i64 } else { 0 };
    let end_off, ok_win = calc_tls_hs_chunk_end(hs_state, prev_ct, start_off, total_n);
    guard ok_win && end_off > start_off && end_off <= hs_stage.len else {
        reactor_request_slot_close(server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return false;
    }
    let slice = hs_stage[start_off..end_off];
    off = end_off;
    if hs_state == REACTOR_TLS_HS_WAIT_SNI {
        reactor_step_async_tls_sni_wait(
            server, epfd, table, leftover_pool, slot, conn, slice, tls_config,
            slot_pool, now_ns, chunk, cork_wire, total_served, stage,
        );
    } else {
        reactor_step_async_tls_handshake(
            server, epfd, table, leftover_pool, slot, conn, slice,
            slot_pool, now_ns, chunk, cork_wire, total_served, stage,
        );
    }
    return true;
}

fn reactor_feed_tls_hs_staged<Stage>(
    server:        server::HttpServer&,
    epfd:          i64,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot:          i64,
    conn:          i64,
    tls_config:    const tls::ServerHandshakeConfig&,
    slot_pool:     ReactorSlotPool&,
    now_ns:        u64,
    chunk:         ReactorIngressBuf&,
    cork_wire:     u8[>..]&,
    total_served:  i64&,
    stage:         Stage&,
) {
    let rx_len = chunk.len;
    guard rx_len > 0 && rx_len <= chunk.bytes.len else {
        reactor_request_slot_close(server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    let hs_stage .= reactor_tls_hs_stage_scratch();
    guard rx_len <= hs_stage.len else {
        reactor_request_slot_close(server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    core::copy_bytes_fast(hs_stage[..], 0, chunk.bytes[..rx_len]);
    chunk.len = 0;

    var off: i64 = 0;
    while off < rx_len {
        guard reactor_step_tls_hs_chunk(
            server, epfd, table, leftover_pool, slot, conn, hs_stage, rx_len, off,
            tls_config, slot_pool, now_ns, chunk, cork_wire, total_served, stage,
        ) else {
            break;
        }
    }
}

// Processes non-blocking ingress traffic on a connection slot via bounded capacity-guarded read loop.
fn reactor_handle_ingress<Stage>(
    server:        server::HttpServer&,
    epfd:          i64,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot:          i64,
    slot_pool:     ReactorSlotPool&,
    timer_wheel:   core::TickTimerWheel&,
    tls_config:    const tls::ServerHandshakeConfig&,
    now_ns:        u64,
    chunk:         ReactorIngressBuf&,
    cork_wire:     u8[>..]&,
    total_served:  i64&,
    stage:         Stage&,
) {
    guard slot >= 0 && slot < table.fds.len && slot < table.leftover_lens.len else { return; }
    let conn = table.fds[slot];
    let prev_len = table.leftover_lens[slot] as i64;
    if server.pipeline.enable_slowloris_timer {
        let phase_sec = resolve_slot_phase_timeout_sec(server, table, slot);
        table.soa_table_touch(slot, core::tick_timer_arm(timer_wheel, phase_sec));
    }

    chunk.len = 0;
    reactor_load_leftover(table, leftover_pool, slot, chunk);

    if !(slot < net::REACTOR_ACCEL_SLOTS && server::g_reactor_accel.slot_ktls_rx[slot]) &&
        slot < table.has_tls.len && slot < table.tls_slots.len &&
        table.has_tls[slot] && table.tls_slots[slot] != 0xFFFF {
        reactor_handle_nonblocking_tls_ingress(
            server, epfd, table, leftover_pool, slot, conn, slot_pool,
            now_ns, chunk, cork_wire, total_served, stage,
        );
        return;
    }

    let any_recvd, is_closed = reactor_read_slot_turns(table, slot, conn, chunk);
    if is_closed {
        reactor_close_and_inc(server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    guard any_recvd || prev_len > 0 else { return; }
    if slot < table.tls_hs_map.len && table.tls_hs_map[slot] != -1 {
        reactor_feed_tls_hs_staged(
            server, epfd, table, leftover_pool, slot, conn, tls_config,
            slot_pool, now_ns, chunk, cork_wire, total_served, stage,
        );
        return;
    }
    reactor_process_slot_plaintext(
        server, epfd, table, leftover_pool, slot, conn, slot_pool, now_ns, chunk, cork_wire, total_served, stage,
    );
}

fn reactor_append_chunk_bytes(chunk: ReactorIngressBuf&, src: const u8[:]) -> bool {
    guard chunk.len >= 0 && src.len >= 0 && REACTOR_INGRESS_CAP <= chunk.bytes.len &&
        chunk.len <= REACTOR_INGRESS_CAP - src.len else {
        return false;
    }
    core::copy_bytes_fast(chunk.bytes[..], chunk.len, src);
    chunk.len += src.len;
    return true;
}

inline fn reactor_slot_tls_ct_view(
    table:         const server::SoAConnTable&,
    leftover_pool: const slice_pool<u8>&,
    slot:          i64,
) -> const u8[:] {
    guard slot >= 0 && slot < table.tls_ct_offs.len && slot < table.tls_ct_lens.len else {
        return "";
    }
    let ct_off = table.tls_ct_offs[slot];
    let ct_len = table.tls_ct_lens[slot] as i64;
    let ct_end = ct_off + ct_len;
    guard ct_len > 0 && ct_off >= 0 && ct_off <= ct_end && ct_end <= leftover_pool.items.len else {
        return "";
    }
    return leftover_pool.items[ct_off..ct_end];
}

fn reactor_unseal_tls_slot_into_plain<B>(
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot:          i64,
    rx_raw:        const u8[:],
    plain_buf:     B&,
) -> tls::SliceUnsealStatus, bool {
    guard slot >= 0 && slot < table.tls_ct_lens.len && slot < table.tls_slots.len else {
        return tls::SliceUnsealStatus.Error, false;
    }
    let tls_slot = table.tls_slots[slot];
    if table.tls_ct_lens[slot] == 0 {
        let cons, st = tls::cipher_slot_unseal_records(tls_slot, rx_raw, plain_buf);
        if st != tls::SliceUnsealStatus.Error && st != tls::SliceUnsealStatus.Closed &&
            cons >= 0 && cons < rx_raw.len {
            return st, reactor_append_slot_tls_ct(table, leftover_pool, slot, rx_raw[cons..]);
        }
        return st, true;
    }
    var rem = rx_raw;
    var last_st = tls::SliceUnsealStatus.NeedMore;
    for _ in rx_raw.len {
        guard rem.len > 0 else { break; }
        guard slot < table.tls_ct_lens.len else {
            return tls::SliceUnsealStatus.Error, false;
        }
        let ct_cur = table.tls_ct_lens[slot] as u32;
        guard ct_cur < (net::REACTOR_TLS_CT_CAP as u32) else {
            return tls::SliceUnsealStatus.Error, false;
        }
        let take = min(rem.len, ((net::REACTOR_TLS_CT_CAP as u32) - ct_cur) as i64);
        guard reactor_append_slot_tls_ct(table, leftover_pool, slot, rem[..take]) else {
            return tls::SliceUnsealStatus.Error, false;
        }
        rem = rem[take..];
        let cons, st = tls::cipher_slot_unseal_records(
            tls_slot, reactor_slot_tls_ct_view(table, leftover_pool, slot), plain_buf,
        );
        reactor_consume_slot_tls_ct(table, leftover_pool, slot, cons);
        last_st = st;
        if st == tls::SliceUnsealStatus.Error || st == tls::SliceUnsealStatus.Closed { return st, true; }
    }
    return last_st, true;
}

fn reactor_unseal_completed_tls_rx<Stage>(
    server:        server::HttpServer&,
    epfd:          i64,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot:          i64,
    conn:          i64,
    rx_raw:        const u8[:],
    slot_pool:     ReactorSlotPool&,
    now_ns:        u64,
    chunk:         ReactorIngressBuf&,
    cork_wire:     u8[>..]&,
    total_served:  i64&,
    stage:         Stage&,
) {
    let plain_buf .= reactor_tls_plain_scratch();
    plain_buf.clear();
    let st, ok = reactor_unseal_tls_slot_into_plain(table, leftover_pool, slot, rx_raw, plain_buf);
    if !ok || st == tls::SliceUnsealStatus.Error {
        reactor_close_and_inc(server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    guard slot >= 0 else { return; }
    if plain_buf.len > 0 {
        guard reactor_append_chunk_bytes(chunk, plain_buf[..]) else {
            reactor_close_and_inc(server, epfd, table, leftover_pool, slot, slot_pool, total_served);
            return;
        }
        reactor_process_slot_plaintext(
            server, epfd, table, leftover_pool, slot, conn, slot_pool,
            now_ns, chunk, cork_wire, total_served, stage,
        );
    } else {
        if slot < table.tls_ct_lens.len && table.tls_ct_lens[slot] > 0 {
            let now_ms = (now_ns / 1000000) as i64;
            arm_slot_phase_deadline(table, slot, now_ms, server.read_header_timeout_ms);
        }
        let chunk_len = chunk.len;
        if chunk_len > 0 {
            guard chunk_len <= chunk.bytes.len &&
                reactor_save_leftover(table, leftover_pool, slot, chunk.bytes[..chunk_len]) else {
                reactor_close_and_inc(server, epfd, table, leftover_pool, slot, slot_pool, total_served);
                return;
            }
        }
    }
    if st == tls::SliceUnsealStatus.Closed && slot < table.fds.len && table.fds[slot] > 0 {
        reactor_request_slot_close(server, epfd, table, leftover_pool, slot, slot_pool, total_served);
    }
}

inline fn reactor_try_attach_ktls(
    server:   const server::HttpServer&,
    slot:     i64,
    fd:       i64,
    tls_slot: u16,
) {
    guard server.enable_ktls_offload && slot >= 0 && slot < net::REACTOR_ACCEL_SLOTS &&
        !server::g_reactor_accel.slot_rx_armed[slot] else {
        return;
    }
    if server::g_default_reactor.ktls_probe_state == 0 {
        server::g_default_reactor.ktls_probe_state = if net_internal::smartnic_probe_ktls() { 1 } else { -1 };
    }
    guard server::g_default_reactor.ktls_probe_state > 0 else { return; }
    let sess, ok_ktls = tls::try_enable_ktls(tls_slot, fd);
    if ok_ktls && sess.rx_offloaded && sess.tx_offloaded {
        server::g_reactor_accel.slot_ktls_rx[slot] = true;
    }
}

inline fn reactor_send_slot_raw_wire(slot: i64, conn: i64, wire: const u8[:]) -> bool {
    guard wire.len > 0 else { return true; }
    if slot >= 0 && slot < net::REACTOR_ACCEL_SLOTS && server::g_reactor_accel.slot_accel[slot] {
        return reactor_submit_slot_accel_tx(slot, conn, wire);
    }
    return net::reactor_drain_cork_wire(conn, wire);
}

inline fn reactor_drain_tls_hs_tx(slot: i64, conn: i64, ep: tls::TlsEndpoint&) -> bool {
    var tx_all: u8[..16384] = [];
    var tx_buf: u8[8192]    = [0; 8192];
    for _ in 8 {
        let n, dst = tls::tls_endpoint_drain_wire(ep, tx_buf[..]);
        guard dst == tls::TlsBackendStatus.Ok else { return false; }
        if n <= 0 { break; }
        guard n <= tx_buf.len else { return false; }
        if tx_all.try_append(tx_buf[..n]) { continue; }
        guard reactor_send_slot_raw_wire(slot, conn, tx_all[..]) else { return false; }
        tx_all.clear();
        guard tx_all.try_append(tx_buf[..n]) else { return false; }
    }
    if tx_all.len > 0 {
        return reactor_send_slot_raw_wire(slot, conn, tx_all[..]);
    }
    return true;
}

inline fn reactor_finish_async_tls_hs<Stage>(
    server:        server::HttpServer&,
    epfd:          i64,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot:          i64,
    conn:          i64,
    hs_i:          i64,
    ep:            tls::TlsEndpoint&,
    rem:           const u8[:],
    slot_pool:     ReactorSlotPool&,
    now_ns:        u64,
    chunk:         ReactorIngressBuf&,
    cork_wire:     u8[>..]&,
    total_served:  i64&,
    stage:         Stage&,
) {
    let trailing_buf .= reactor_tls_seal_scratch();
    trailing_buf.resize(16648, 0);
    let sni_host = tls::tls_endpoint_client_sni(ep);
    let tls_slot, trailing_len, ok_fin = tls::server_handshake_finish_slot(ep, trailing_buf[..]);
    reactor_release_tls_hs_rsa(server::g_default_reactor, hs_i);
    if hs_i >= 0 && hs_i < server::g_default_reactor.tls_hs_in_use.len {
        server::g_default_reactor.tls_hs_in_use[hs_i] = false;
    }
    if slot >= 0 && slot < table.tls_hs_map.len {
        table.tls_hs_map[slot] = -1;
    }
    clear_slot_phase_deadline(table, slot);
    guard ok_fin && slot >= 0 && slot < table.has_tls.len && slot < table.tls_slots.len else {
        trailing_buf.clear();
        reactor_request_slot_close(server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    table.has_tls[slot] = true;
    table.tls_slots[slot] = tls_slot;
    let sni_n = sni_host.len;
    if slot < table.tls_snis.len && sni_n > 0 && sni_n <= 255 {
        let _ = table.tls_snis[slot].try_set(sni_host[0..sni_n]);
    }
    if trailing_len == 0 && rem.len == 0 {
        trailing_buf.clear();
        let now_ms = (now_ns / 1000000) as i64;
        arm_slot_phase_deadline(table, slot, now_ms, server.read_header_timeout_ms);
        reactor_try_attach_ktls(server, slot, conn, tls_slot);
        return;
    }
    var app_ct: u8[..32768] = [];
    if trailing_len > 0 && (trailing_len > trailing_buf.len || !app_ct.try_append(trailing_buf[..trailing_len])) {
        trailing_buf.clear();
        reactor_request_slot_close(server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    trailing_buf.clear();
    if rem.len > 0 && !app_ct.try_append(rem) {
        reactor_request_slot_close(server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    chunk.len = 0;
    reactor_unseal_completed_tls_rx(
        server, epfd, table, leftover_pool, slot, conn, app_ct[..], slot_pool,
        now_ns, chunk, cork_wire, total_served, stage,
    );
}

inline fn reactor_load_tls_hs_input(
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot:          i64,
    rx_raw:        const u8[:],
    hs_in:         u8[..32768]&,
) -> bool {
    if slot < table.tls_ct_lens.len && table.tls_ct_lens[slot] > 0 {
        let prev_ct = reactor_slot_tls_ct_view(table, leftover_pool, slot);
        let ok_prev = hs_in.try_append(prev_ct);
        reactor_free_slot_tls_ct(table, leftover_pool, slot);
        guard ok_prev else { return false; }
    }
    return hs_in.try_append(rx_raw);
}

fn reactor_step_async_tls_handshake<Stage>(
    server:        server::HttpServer&,
    epfd:          i64,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot:          i64,
    conn:          i64,
    rx_raw:        const u8[:],
    slot_pool:     ReactorSlotPool&,
    now_ns:        u64,
    chunk:         ReactorIngressBuf&,
    cork_wire:     u8[>..]&,
    total_served:  i64&,
    stage:         Stage&,
) {
    var close_on_exit = true;
    defer if close_on_exit {
        reactor_request_slot_close(server, epfd, table, leftover_pool, slot, slot_pool, total_served);
    };
    guard slot >= 0 && slot < table.tls_hs_map.len else { return; }
    let hs_i = table.tls_hs_map[slot] as i64;
    guard hs_i >= 0 && hs_i < REACTOR_MAX_TLS_HANDSHAKES &&
        server::g_default_reactor.tls_hs_in_use[hs_i] else {
        return;
    }
    var hs_in: u8[..32768] = [];
    guard reactor_load_tls_hs_input(table, leftover_pool, slot, rx_raw, hs_in) else { return; }
    let ep .= server::g_default_reactor.tls_hs_eps[hs_i];
    var rem: const u8[:] = hs_in[..];
    for _ in 8 {
        if rem.len > 0 {
            let fed, fst = tls::tls_endpoint_feed_wire(ep, rem);
            if fst == tls::TlsBackendStatus.Ok && fed >= 0 && fed <= rem.len {
                rem = rem[fed..];
            } else if fst != tls::TlsBackendStatus.WantWrite {
                return;
            }
        }
        let hst = tls::tls_endpoint_step_handshake(ep);
        guard reactor_drain_tls_hs_tx(slot, conn, ep) else { return; }
        if hst == tls::TlsBackendStatus.Ok || tls::tls_endpoint_is_established(ep) {
            close_on_exit = false;
            reactor_finish_async_tls_hs(
                server, epfd, table, leftover_pool, slot, conn, hs_i, ep, rem,
                slot_pool, now_ns, chunk, cork_wire, total_served, stage,
            );
            return;
        }
        if hst == tls::TlsBackendStatus.WantRead && rem.len == 0 { break; }
        guard hst == tls::TlsBackendStatus.WantRead || hst == tls::TlsBackendStatus.WantWrite else { return; }
    }
    close_on_exit = !reactor_append_slot_tls_ct(table, leftover_pool, slot, rem);
}

inline fn reactor_alloc_hs_from_cfg(
    cfg:      const tls::ServerHandshakeConfig&,
    rsa_slot: i32 = -1,
    rsa_gen:  u32 = 0,
) -> i16 {
    var ep, ok_start = tls::server_handshake_start(cfg);
    guard ok_start else { return -1; }
    let hs_idx = alloc_reactor_tls_hs_slot(ep, rsa_slot, rsa_gen);
    guard hs_idx >= 0 else {
        tls::tls_endpoint_close(ep);
        return -1;
    }
    return hs_idx;
}

fn reactor_open_sni_tls_hs_slot(
    server:     const server::HttpServer&,
    ch_payload: const u8[:],
    tls_config: const tls::ServerHandshakeConfig&,
) -> i16 {
    var sni_host: u8[..255] = [];
    var creds = server::SniCredentials { .. };
    var ok_sni = false;
    if tls::extract_client_hello_sni(ch_payload, sni_host) {
        creds, ok_sni = server::resolve_sni_credentials(server, sni_host[..]);
    }
    if ok_sni {
        var sni_cfg = build_sni_server_handshake_config(server, sni_host[..], tls_config);
        defer tls::release_server_credentials(sni_cfg);
        guard tls::load_server_credentials_pem(creds.cert_pem, creds.key_pem, sni_cfg) else {
            return -1;
        }
        let hs_idx = reactor_alloc_hs_from_cfg(sni_cfg, sni_cfg.rsa_key_slot, sni_cfg.rsa_key_gen);
        if hs_idx >= 0 {
            sni_cfg.rsa_key_slot = -1;
            sni_cfg.rsa_key_gen = 0;
        }
        return hs_idx;
    }
    return reactor_alloc_hs_from_cfg(tls_config);
}

// Reassembles fragmented TLS ClientHello handshake records without mutating `ct` (RFC 8446 Section 5.1).
// Returns 1 when a complete handshake message is assembled, 0 if more bytes are needed, or -1 on error.
//
// Example:
//   ct = "\x16\x03\x01\x00\x04\x01\x00\x00\x00", out_ch = []
//   returns: 1, out_ch = "\x01\x00\x00\x00"
fn reactor_reassemble_client_hello(ct: const u8[:], out_ch: u8[..16384]&) -> i32 {
    out_ch.clear();
    var rem = ct;
    for _ in ct.len {
        guard rem.len >= 5 else { break; }
        guard rem[0] == rfc::TLS_CONTENT_HANDSHAKE else { return -1; }
        let rec_len = core::read_be_u16(rem, 3) as i64;
        guard rec_len > 0 && rec_len <= 16384 else { return -1; }
        let next_off = 5 + rec_len;
        if next_off > rem.len { return 0; }
        guard out_ch.try_append(rem[5..next_off]) else { return -1; }
        rem = rem[next_off..];
        guard out_ch.len >= 4 else { continue; }
        guard out_ch[0] == 0x01 else { return -1; }
        let msg_len = core::read_be_u24(out_ch[..], 1) as i64;
        guard msg_len <= 16380 else { return -1; }
        if out_ch.len >= 4 + msg_len {
            out_ch.resize(4 + msg_len);
            return 1;
        }
    }
    return 0;
}

fn reactor_step_async_tls_sni_wait<Stage>(
    server:        server::HttpServer&,
    epfd:          i64,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot:          i64,
    conn:          i64,
    rx_raw:        const u8[:],
    tls_config:    const tls::ServerHandshakeConfig&,
    slot_pool:     ReactorSlotPool&,
    now_ns:        u64,
    chunk:         ReactorIngressBuf&,
    cork_wire:     u8[>..]&,
    total_served:  i64&,
    stage:         Stage&,
) {
    guard reactor_append_slot_tls_ct(table, leftover_pool, slot, rx_raw) else {
        reactor_request_slot_close(server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    let ct = reactor_slot_tls_ct_view(table, leftover_pool, slot);
    var ch_buf: u8[..16384] = [];
    let ch_st = reactor_reassemble_client_hello(ct, ch_buf);
    if ch_st == 0 { return; }
    guard ch_st > 0 else {
        reactor_request_slot_close(server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    let hs_idx = reactor_open_sni_tls_hs_slot(server, ch_buf[..], tls_config);
    guard hs_idx >= 0 && slot >= 0 && slot < table.tls_hs_map.len else {
        reactor_request_slot_close(server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    table.tls_hs_map[slot] = hs_idx;
    reactor_step_async_tls_handshake(
        server, epfd, table, leftover_pool, slot, conn, "",
        slot_pool, now_ns, chunk, cork_wire, total_served, stage,
    );
}

fn reactor_handle_completed_rx<Stage>(
    server:        server::HttpServer&,
    epfd:          i64,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot:          i64,
    rx_raw:        const u8[:],
    tls_config:    const tls::ServerHandshakeConfig&,
    slot_pool:     ReactorSlotPool&,
    timer_wheel:   core::TickTimerWheel&,
    now_ns:        u64,
    chunk:         ReactorIngressBuf&,
    cork_wire:     u8[>..]&,
    total_served:  i64&,
    stage:         Stage&,
) {
    guard slot >= 0 && slot < table.fds.len else { return; }
    let conn = table.fds[slot];
    guard conn > 0 else { return; }
    if server.pipeline.enable_slowloris_timer {
        let phase_sec = resolve_slot_phase_timeout_sec(server, table, slot);
        table.soa_table_touch(slot, core::tick_timer_arm(timer_wheel, phase_sec));
    }
    if slot < table.tls_hs_map.len && table.tls_hs_map[slot] == REACTOR_TLS_HS_WAIT_SNI {
        reactor_step_async_tls_sni_wait(
            server, epfd, table, leftover_pool, slot, conn, rx_raw, tls_config,
            slot_pool, now_ns, chunk, cork_wire, total_served, stage,
        );
        return;
    }
    if slot < table.tls_hs_map.len && table.tls_hs_map[slot] >= 0 {
        reactor_step_async_tls_handshake(
            server, epfd, table, leftover_pool, slot, conn, rx_raw,
            slot_pool, now_ns, chunk, cork_wire, total_served, stage,
        );
        return;
    }
    chunk.len = 0;
    reactor_load_leftover(table, leftover_pool, slot, chunk);

    if slot < table.has_tls.len && slot < table.tls_slots.len &&
        table.has_tls[slot] && table.tls_slots[slot] != 0xFFFF {
        reactor_unseal_completed_tls_rx(
            server, epfd, table, leftover_pool, slot, conn, rx_raw, slot_pool,
            now_ns, chunk, cork_wire, total_served, stage,
        );
        return;
    }

    guard reactor_append_chunk_bytes(chunk, rx_raw) else {
        reactor_close_and_inc(server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    if chunk.len > 0 {
        reactor_process_slot_plaintext(
            server, epfd, table, leftover_pool, slot, conn, slot_pool, now_ns, chunk, cork_wire, total_served, stage,
        );
    }
}

// Dispatches ready epoll/kqueue events for plain or TLS reactor connection slots with `<Stage>`.
fn reactor_dispatch_events<Stage>(
    server:        server::HttpServer&,
    epfd:          i64,
    listener_fd:   i64,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    timer_wheel:   core::TickTimerWheel&,
    tls_config:    const tls::ServerHandshakeConfig&,
    is_tls:        bool,
    ready_udata:   const u64[:],
    now_ns:        u64,
    chunk:         ReactorIngressBuf&,
    cork_wire:     u8[>..]&,
    total_served:  i64&,
    stage:         Stage&,
) {
    for &udata in ready_udata {
        if udata == net::EPOLL_LISTENER_TAG && is_tls {
            reactor_accept_tls_client(
                server, listener_fd, epfd, table, leftover_pool, slot_pool,
                timer_wheel, tls_config, total_served,
            );
            continue;
        }
        if udata == net::EPOLL_LISTENER_TAG {
            reactor_drain_listener(
                server, listener_fd, epfd, table, leftover_pool, slot_pool, timer_wheel, total_served,
            );
            continue;
        }
        let slot = (udata & 0xFFFFFFFF) as i64;
        let gen = ((udata >> 32) & 0xFFFFFFFF) as u32;
        guard slot >= 0 && slot < table.generations.len else { continue; }
        guard (gen == 0 || table.generations[slot] == gen) && is_active_slot(table, slot) else { continue; }
        reactor_handle_ingress(
            server, epfd, table, leftover_pool, slot, slot_pool,
            timer_wheel, tls_config, now_ns, chunk, cork_wire, total_served, stage,
        );
    }
}

inline fn reactor_try_start_async_tls_hs(
    server:        server::HttpServer&,
    client_fd:     i64,
    epfd:          i64,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    timer_wheel:   core::TickTimerWheel&,
    tls_config:    const tls::ServerHandshakeConfig&,
    hdr_sec:       u8,
    total_served:  i64&,
) -> bool {
    let _ = net::tcp_set_nonblocking(client_fd, true);
    let slot = reactor_alloc_or_evict_slot(
        server.pipeline, epfd, table, leftover_pool, slot_pool, timer_wheel, total_served,
    );
    guard slot >= 0 else { return false; }
    var hs_idx: i16 = REACTOR_TLS_HS_WAIT_SNI;
    if server::sni_registry_count(server.sni_registry) == 0 {
        hs_idx = reactor_alloc_hs_from_cfg(tls_config);
        guard hs_idx >= 0 else {
            free_reactor_conn_slot(slot_pool, slot);
            return false;
        }
    }
    let now_ms = (core::monotonic_now().as_nanos() / 1000000) as i64;
    reactor_init_slot_record(table, leftover_pool, client_fd, slot, timer_wheel, hdr_sec);
    if slot < table.tls_hs_map.len {
        table.tls_hs_map[slot] = hs_idx;
    }
    arm_slot_phase_deadline(table, slot, now_ms, server.tls_handshake_timeout_ms);
    if !net::reactor_bind_slot_backend(server::g_reactor_accel, slot, client_fd) {
        reactor_close_and_inc(server, epfd, table, leftover_pool, slot, slot_pool, total_served);
    }
    return true;
}

fn reactor_accept_single_tls_fd(
    server:        server::HttpServer&,
    client_fd:     i64,
    epfd:          i64,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    timer_wheel:   core::TickTimerWheel&,
    tls_config:    const tls::ServerHandshakeConfig&,
    total_served:  i64&,
) {
    if server.tcp_user_timeout_ms > 0 {
        let _ = net::tcp_set_user_timeout(client_fd, server.tcp_user_timeout_ms);
    }
    let hdr_sec = resolve_reactor_header_sec(server);
    if reactor_try_start_async_tls_hs(
        server, client_fd, epfd, table, leftover_pool, slot_pool,
        timer_wheel, tls_config, hdr_sec, total_served,
    ) {
        return;
    }
    net::tcp_close(client_fd);
    total_served += 1;
}

fn reactor_accept_tls_client(
    server:        server::HttpServer&,
    listener_fd:   i64,
    epfd:          i64,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    timer_wheel:   core::TickTimerWheel&,
    tls_config:    const tls::ServerHandshakeConfig&,
    total_served:  i64&,
) {
    loop {
        let client_fd = net::tcp_accept_nonblocking(listener_fd);
        if client_fd <= 0 { break; }
        reactor_accept_single_tls_fd(
            server, client_fd, epfd, table, leftover_pool, slot_pool, timer_wheel, tls_config, total_served,
        );
    }
}

// Classifies a single kTLS `smartnic_recv_record` outcome into `(app_bytes, any_recvd, should_close)`.
fn classify_ktls_recv_turn(
    recvd:        i32,
    rtype:        u8,
    rec_bytes:    const u8[:],
    buffered_len: i64,
) -> i64, bool, bool {
    if recvd == -2 {
        return 0, buffered_len > 0, false;
    }
    if recvd <= 0 || rtype == rfc::TLS_CONTENT_ALERT {
        return 0, buffered_len > 0, buffered_len == 0;
    }
    if rtype == rfc::TLS_CONTENT_APPLICATION_DATA {
        return recvd, true, false;
    }
    if rtype == rfc::TLS_CONTENT_HANDSHAKE {
        let hs_len = min(recvd as i64, rec_bytes.len);
        let ctl = tls::inspect_unsealed_handshake_control(rec_bytes[..hs_len]);
        return 0, buffered_len > 0, ctl != tls::SliceUnsealStatus.ControlHandled;
    }
    return 0, buffered_len > 0, false;
}

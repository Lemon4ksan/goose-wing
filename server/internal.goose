// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal helpers for server cache, cork, edge_filter, profiler, sni, soa_timer, and stream_consumer.
// ============================================================================
// Shared Internal Server Helpers (server/internal.goose)
// ----------------------------------------------------------------------------
//   cache LRU list helpers | cork chunked writer | SNI pattern checks
//   SoAConnTable timer-wheel & free-slot helpers | fixed/chunked stream readers
//
// Usage:
//   server_internal::touch_cache_lru(cache, idx);
//   let valid = server_internal::is_active_slot(table, slot);
// ============================================================================
namespace wing_server_internal;

import core;
import rfc.http;
import http.headers;
import http.headers.chunked;
import http.response;
import net.tcp;
import tls.x509;
import .cache;
import .cork;
import .h1_serialize_internal;
import .pool;
import .sni;
import .soa_timer;
import .stream_consumer;

namespace core = wing_core;
namespace http = wing_http;
namespace net = wing_net;
namespace rfc = wing_rfc;
namespace server = wing_server;
namespace tls = wing_tls;

inline fn unlink_cache_prev(cache: server::HttpRouteCache&, idx: i32, prev: i64, next: i64) {
    if prev < 0 && cache.lru_head == idx {
        cache.lru_head = next as i32;
    } else {
        let pg = server::route_cache_entry_gidx(cache, prev);
        if pg >= 0 && pg < server::g_route_cache_entries.len {
            server::g_route_cache_entries[pg].value.next_lru = next as i32;
        }
    }
}

// Detaches `idx` from the intrusive doubly-linked LRU list in O(1).
fn detach_cache_lru(cache: server::HttpRouteCache&, idx: i32) {
    let g_idx = server::route_cache_entry_gidx(cache, idx);
    guard g_idx >= 0 && g_idx < server::g_route_cache_entries.len else { return; }
    let node .= server::g_route_cache_entries[g_idx].value;
    let prev: i64 = node.prev_lru;
    let next: i64 = node.next_lru;
    node.prev_lru = -1;
    node.next_lru = -1;
    unlink_cache_prev(cache, idx, prev, next);
    if next < 0 && cache.lru_tail == idx {
        cache.lru_tail = prev as i32;
    } else {
        let ng = server::route_cache_entry_gidx(cache, next);
        if ng >= 0 && ng < server::g_route_cache_entries.len {
            server::g_route_cache_entries[ng].value.prev_lru = prev as i32;
        }
    }
}

// Appends `idx` to the MRU tail (`lru_tail`) of the intrusive LRU list in O(1).
fn attach_cache_lru_tail(cache: server::HttpRouteCache&, idx: i32) {
    let g_idx = server::route_cache_entry_gidx(cache, idx);
    guard g_idx >= 0 && g_idx < server::g_route_cache_entries.len else { return; }
    let tail = cache.lru_tail;
    let node .= server::g_route_cache_entries[g_idx].value;
    node.prev_lru = tail;
    node.next_lru = -1;
    if tail < 0 {
        cache.lru_head = idx;
    } else {
        let tg = server::route_cache_entry_gidx(cache, tail);
        if tg >= 0 && tg < server::g_route_cache_entries.len {
            server::g_route_cache_entries[tg].value.next_lru = idx;
        }
    }
    cache.lru_tail = idx;
}

// Promotes `idx` to the MRU tail in O(1) (`OrderedDict.move_to_end` equivalent).
fn touch_cache_lru(cache: server::HttpRouteCache&, idx: i32) {
    guard idx >= 0 && idx < cache.entry_slots.len else { return; }
    if cache.lru_tail == idx {
        return;
    }
    detach_cache_lru(cache, idx);
    attach_cache_lru_tail(cache, idx);
}

inline fn route_entry_matches(e: const server::CacheEntry&, handler_id: i32, url_key: const u8[:]) -> bool {
    guard e.is_valid && e.wire.len > 0 else { return false; }
    if e.handler_id >= 0 {
        return handler_id == e.handler_id && e.url_key[..] == url_key;
    }
    if e.url_key.len > 0 || url_key.len > 0 {
        return e.url_key[..] == url_key;
    }
    return handler_id < 0;
}

inline fn populate_cache_entry<Dst>(
    entry:        Dst&,
    now_ms:       u64,
    wire_data:    const u8[:],
    handler_id:   i32,
    content_type: const u8[:],
    url_key:      const u8[:],
    etag:         const u8[:],
) {
    let _ = entry.wire.try_set(wire_data);
    let _ = entry.content_type.try_set(content_type);
    let _ = entry.url_key.try_set(url_key);
    let _ = entry.etag.try_set(etag);
    entry.handler_id = handler_id;
    entry.created_ms = now_ms;
    entry.is_valid = true;
}

inline fn sync_active_cache_entry(c: server::HttpRouteCache&, e: const server::CacheEntry&) {
    if !c.is_valid || c.handler_id != e.handler_id || c.created_ms != e.created_ms || c.url_key[..] != e.url_key[..] {
        populate_cache_entry(
            c, e.created_ms, e.wire[..], e.handler_id, e.content_type[..], e.url_key[..], e.etag[..]);
    }
}

inline fn classify_cache_age(c: const server::HttpRouteCache&, created_ms: u64, now_ms: u64) -> server::CacheLookup {
    let age = core::sub_sat_u64(now_ms, created_ms);
    if age <= c.lower_expiry_ms {
        return server::CacheLookup.HitFresh;
    }
    if age <= c.upper_expiry_ms {
        return server::CacheLookup.HitStaleNeedsUpdate;
    }
    return server::CacheLookup.Miss;
}

// RFC 9112 Section 7.1: Chunked Transfer Coding - writes `<hex>\r\n<payload>\r\n` atomically into `sc`.
fn cork_write_chunk_frame(sc: server::ServerCork&, chunk_hdr: const u8[:], payload: const u8[:]) -> i32 {
    guard sc.sock_fd > 0 else { return -1; }
    let head_body_len = core::add_sat_i64(chunk_hdr.len, payload.len);
    let frame_len = core::add_sat_i64(head_body_len, 2);
    if frame_len > sc.buffer.cork_available() {
        let flushed = server::server_cork_flush(sc);
        guard flushed >= 0 && sc.buffer.cork_is_empty() else { return -1; }
    }
    if frame_len <= sc.buffer.cork_available() {
        let _ = sc.buffer.cork_write(chunk_hdr);
        let _ = sc.buffer.cork_write(payload);
        let _ = sc.buffer.cork_write("\r\n");
        return frame_len as i32;
    }

    let w1 = net::tcp_send2(sc.sock_fd, chunk_hdr, payload);
    guard w1 >= 0 && w1 == head_body_len else { return -1; }
    let w2 = net::tcp_send(sc.sock_fd, "\r\n");
    guard w2 == 2 else { return -1; }
    return core::add_sat_i64(w1, w2) as i32;
}

inline fn cork_write_next_chunk_frame(
    sc: server::ServerCork&, body: const u8[:], off: i64&, total_written: i64&) -> bool {
    let off_v: i64 = off;
    let cur = clamp(off_v, 0, body.len);
    let chunk_n = min(core::sub_sat_i64(body.len, cur), 4096);
    let chunk_end = clamp(core::add_sat_i64(cur, chunk_n), cur, body.len);
    var chunk_hdr: u8[..32] = [];
    (chunk_n as u64).format_u64_hex(chunk_hdr);
    chunk_hdr.append("\r\n");
    let w_chunk = cork_write_chunk_frame(sc, chunk_hdr[..], body[cur..chunk_end]);
    guard w_chunk >= 0 else { return false; }
    total_written = core::add_sat_i64(total_written, w_chunk);
    off = chunk_end;
    return true;
}

fn write_cork_chunked_response_stream<Res>(sc: server::ServerCork&, res: const Res&, server_name: const u8[:]) -> i32 {
    // RFC 9112 Section 6.1: Transfer-Encoding - forbidden in 1xx/204/304 and HTTP/1.0 responses
    guard sc.sock_fd > 0 && !rfc::is_empty_body_status(res.status_code) &&
        res.protocol[..] != "HTTP/1.0" else { return -1; }
    if res.body.len <= 8192 {
        var wire_out: u8[..16384] = [];
        if try_serialize_http1_chunked_response(res, server_name, 4096, wire_out) {
            return server::server_cork_write(sc, wire_out[..]);
        }
    }
    var empty_res = http::Response {
        status_code: res.status_code, headers: res.headers,
        trailers:    res.trailers, presence_mask: res.presence_mask, ..
    };
    var hdr_wire: u8[..8192] = [];
    guard try_serialize_http1_chunked_response(empty_res, server_name, 4096, hdr_wire) else { return -1; }
    let hw = hdr_wire[..];
    let term_idx = core::fast_find_crlfcrlf(hw);
    let hdr_end = term_idx + 4;
    guard term_idx >= 0 && hdr_end >= 0 && hdr_end <= hw.len else { return -1; }
    let hdr_slice = hw[..hdr_end];
    let tail_slice = hw[hdr_end..];
    let hdr_sent = server::server_cork_write(sc, hdr_slice);
    guard hdr_sent >= 0 else { return -1; }
    var total_written: i64 = hdr_sent;
    let body_len = res.body.len;
    var off: i64 = 0;
    while off < body_len {
        guard cork_write_next_chunk_frame(sc, res.body, off, total_written) else { return -1; }
    }
    let w_tail = server::server_cork_write(sc, tail_slice);
    guard w_tail >= 0 else { return -1; }
    return core::add_sat_i64(total_written, w_tail) as i32;
}

fn has_non_empty_header_value(headers: const http::HeaderMap&, req_name: const u8[:]) -> bool {
    for &e in headers.entries {
        if http::entry_name(headers, e).eq_ascii_fold(req_name) && http::entry_value(headers, e).trim_lws().len > 0 {
            return true;
        }
    }
    return false;
}

inline fn is_valid_sni_pattern(p_norm: const u8[:]) -> bool {
    guard p_norm.len > 0 && p_norm.len <= server::MAX_SNI_HOSTNAME_LEN && p_norm != "*" &&
        !tls::x509_is_ip_literal(p_norm) && !p_norm.contains_byte(':') else { return false; }
    if p_norm[0] == '*' {
        guard p_norm.len >= 3 && p_norm[1] == '.' && p_norm[2..].contains_byte('.') else { return false; }
    }
    return tls::validate_san_dns_name(p_norm);
}

inline fn is_valid_sni_hostname(h_norm: const u8[:]) -> bool {
    guard h_norm.len > 0 && !h_norm.contains_byte('*') &&
        !tls::x509_is_ip_literal(h_norm) && !h_norm.contains_byte(':') else { return false; }
    return tls::validate_san_dns_name(h_norm);
}

// Advances high-water mark for allocated connection slots.
inline fn advance_high_water_mark(current_limit: i64, slot: i64) -> i64 {
    let next_slot = core::add_sat_i64(slot, 1);
    return max(next_slot, current_limit);
}

// Returns whether `slot` is within the materialized bounds of the SoA connection table.
inline fn is_valid_slot(table: const server::SoAConnTable&, slot: i64) -> bool {
    return slot >= 0 && slot < table.fds.len;
}

// Returns whether `slot` is in bounds and currently holds an active file descriptor.
inline fn is_active_slot(table: const server::SoAConnTable&, slot: i64) -> bool {
    return slot >= 0 && slot < table.fds.len && table.fds[slot] > 0;
}

inline fn soa_free_mark_free(table: server::SoAConnTable&, slot: i64) {
    guard slot >= 0 else { return; }
    let l0_idx = slot >> 6;
    while table.free_l0.len <= l0_idx {
        table.free_l0.push(0);
    }
    table.free_l0[l0_idx] |= (1 as u64) << ((slot & 63) as u32);
    let l1_idx = l0_idx >> 6;
    while table.free_l1.len <= l1_idx {
        table.free_l1.push(0);
    }
    table.free_l1[l1_idx] |= (1 as u64) << ((l0_idx & 63) as u32);
}

inline fn soa_free_mark_used(table: server::SoAConnTable&, slot: i64) {
    guard slot >= 0 else { return; }
    let l0_idx = slot >> 6;
    guard l0_idx < table.free_l0.len else { return; }
    table.free_l0[l0_idx] &= ~((1 as u64) << ((slot & 63) as u32));
    if table.free_l0[l0_idx] == 0 {
        let l1_idx = l0_idx >> 6;
        if l1_idx < table.free_l1.len {
            table.free_l1[l1_idx] &= ~((1 as u64) << ((l0_idx & 63) as u32));
        }
    }
}

inline fn soa_free_decode_l1(table: const server::SoAConnTable&, l1_i: i64, limit: i64) -> i64 {
    guard l1_i >= 0 && l1_i < table.free_l1.len else { return -1; }
    let l0_idx = core::add_sat_i64(l1_i << 6, ctz(table.free_l1[l1_i]));
    guard l0_idx >= 0 && l0_idx < table.free_l0.len && table.free_l0[l0_idx] != 0 else { return -1; }
    let slot = core::add_sat_i64(l0_idx << 6, ctz(table.free_l0[l0_idx]));
    return if slot >= 0 && slot < limit { slot } else { -1 };
}

inline fn soa_free_find_lowest(table: const server::SoAConnTable&, limit: i64) -> i64 {
    var found_l1: i64 = -1;
    for l1_i in table.free_l1.len {
        if table.free_l1[l1_i] != 0 {
            found_l1 = l1_i;
            break;
        }
    }
    return soa_free_decode_l1(table, found_l1, limit);
}

inline fn unlink_soa_timer_neighbors(
    table: server::SoAConnTable&, slot: i64, old_b: i64, prev_s: i64, next_s: i64) {
    guard old_b >= 0 && old_b < 240 else { return; }
    if prev_s < 0 {
        if table.wheel_heads[old_b] == (slot as i32) {
            table.wheel_heads[old_b] = next_s as i32;
        }
    } else if prev_s < table.timer_links.len {
        table.timer_links[prev_s].next = next_s as i32;
    }
    if next_s >= 0 && next_s < table.timer_links.len {
        table.timer_links[next_s].prev = prev_s as i32;
    }
}

inline fn soa_wheel_unlink(table: server::SoAConnTable&, slot: i64) {
    guard slot >= 0 && slot < table.timeout_ticks.len && slot < table.timer_links.len else { return; }
    let old_b = table.timeout_ticks[slot] as i64;
    table.timeout_ticks[slot] = server::SOA_INVALID_TICK;
    guard old_b >= 0 && old_b < 240 else { return; }
    let link .= table.timer_links[slot];
    let prev_s: i64 = link.prev;
    let next_s: i64 = link.next;
    link.prev = -1;
    link.next = -1;
    unlink_soa_timer_neighbors(table, slot, old_b, prev_s, next_s);
    let w = old_b >> 6;
    if table.wheel_heads[old_b] < 0 && w >= 0 && w < 4 {
        table.wheel_mask[w] &= ~((1 as u64) << ((old_b & 63) as u32));
    }
}

inline fn soa_wheel_link(table: server::SoAConnTable&, slot: i64, new_tick: u8) {
    let b = new_tick as i64;
    let w = b >> 6;
    guard slot >= 0 && slot < table.timeout_ticks.len && slot < table.timer_links.len &&
        b >= 0 && b < 240 && w >= 0 && w < 4 else { return; }
    table.timeout_ticks[slot] = new_tick;
    let old_head = table.wheel_heads[b];
    let link .= table.timer_links[slot];
    link.prev = -1;
    link.next = old_head;
    if old_head >= 0 && old_head < table.timer_links.len {
        table.timer_links[old_head].prev = slot as i32;
    }
    table.wheel_heads[b] = slot as i32;
    table.wheel_mask[w] |= (1 as u64) << ((b & 63) as u32);
}

inline fn soa_wheel_relink(table: server::SoAConnTable&, slot: i64, new_tick: u8) {
    guard slot >= 0 && slot < table.timeout_ticks.len && table.timeout_ticks[slot] != new_tick else { return; }
    soa_wheel_unlink(table, slot);
    soa_wheel_link(table, slot, new_tick);
}

inline fn set_wheel_mask_range(mask: u64[4]&, lo: i64, hi: i64) {
    guard lo >= 0 && hi >= lo && hi < 240 else { return; }
    let lo_w = lo >> 6;
    let hi_w = hi >> 6;
    let hi_end = min(core::add_sat_i64(hi_w, 1), 4);
    for w in lo_w..hi_end {
        let start_bit = if w == lo_w { (lo & 63) as u32 } else { 0 };
        let end_bit = if w == hi_w { (hi & 63) as u32 } else { 63 };
        let lo_m = ~(((1 as u64) << start_bit) - 1);
        let hi_m = if end_bit == 63 { 0xFFFFFFFFFFFFFFFF } else { ((1 as u64) << (end_bit + 1)) - 1 };
        mask[w] |= lo_m & hi_m;
    }
}

inline fn build_elapsed_wheel_mask(wheel: const core::TickTimerWheel&) -> u64[4] {
    if wheel.last_elapsed >= core::TICK_TIMER_MODULO {
        return [0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 0x0000FFFFFFFFFFFF];
    }
    var mask: u64[4] = [0; 4];
    let mod_n = core::TICK_TIMER_MODULO as i64;
    let start = core::rem_euclid_i64(core::add_sat_i64(wheel.prev_tick, 1), mod_n);
    let end = core::rem_euclid_i64(core::add_sat_i64(wheel.prev_tick, wheel.last_elapsed), mod_n);
    if start <= end {
        set_wheel_mask_range(mask, start, end);
    } else {
        set_wheel_mask_range(mask, start, 239);
        set_wheel_mask_range(mask, 0, end);
    }
    return mask;
}

inline fn step_wheel_bucket_node(
    table: const server::SoAConnTable&, bucket: i64, out_expired: i64[:], cur: i64&, count: i64&) {
    let c = cur;
    let cnt = count;
    guard c >= 0 && c < table.timer_links.len && c < table.fds.len &&
        c < table.timeout_ticks.len && cnt >= 0 && cnt < out_expired.len else {
        cur = -1;
        return;
    }
    let next_s: i64 = table.timer_links[c].next;
    if table.fds[c] > 0 && table.timeout_ticks[c] == (bucket as u8) {
        out_expired[cnt] = c;
        count = core::add_sat_i64(cnt, 1);
    }
    cur = next_s;
}

inline fn collect_wheel_bucket_expired(
    table: const server::SoAConnTable&, bucket: i64, out_expired: i64[:], expired_n: i64) -> i64 {
    guard bucket >= 0 && bucket < 240 && expired_n >= 0 else { return expired_n; }
    var count = expired_n;
    var cur: i64 = table.wheel_heads[bucket];
    let out_cap = out_expired.len;
    while cur >= 0 && count < out_cap {
        step_wheel_bucket_node(table, bucket, out_expired, cur, count);
    }
    return count;
}

// Verifies all 34 per-slot SoA columns and timer_links remain aligned with fds.len.
fn soa_table_columns_aligned(table: const server::SoAConnTable&) -> bool {
    let n = table.fds.len;
    let io_ok = table.generations.len == n && table.timeout_ticks.len == n &&
        table.half_close_deadlines_ms.len == n && table.tx_stall_deadlines_ms.len == n &&
        table.phase_deadlines_ms.len == n && table.leftover_lens.len == n &&
        table.leftover_offs.len == n && table.tls_ct_lens.len == n &&
        table.tls_ct_offs.len == n && table.tx_offs.len == n &&
        table.tx_caps.len == n && table.tx_lens.len == n &&
        table.tx_write_armed.len == n && table.close_after_tx.len == n &&
        table.conn_slots.len == n && table.timer_links.len == n;
    let proto_ok = table.is_ws.len == n && table.ws_slot_map.len == n &&
        table.proxy_verified.len == n && table.proxy_verified_gen.len == n &&
        table.proxy_verified_conn.len == n && table.proxy_verified_hash.len == n &&
        table.sent_100_continue.len == n && table.tls_ep_map.len == n &&
        table.tls_alpn_is_h1.len == n && table.is_h2.len == n &&
        table.h2_slot_map.len == n && table.has_tls.len == n &&
        table.tls_slots.len == n && table.tls_hs_map.len == n &&
        table.tls_sni_idx.len == n && table.has_peer_ip.len == n &&
        table.peer_ip_hashes.len == n && table.peer_ips.len == n;
    return io_ok && proto_ok;
}

// Appends one inactive row across all 34 per-slot columns plus timer_links in exact lockstep
// with reset_soa_slot_fields. Sparse tls_snis entries grow lazily in soa_table_set_tls_sni.
fn push_inactive_soa_slot(table: server::SoAConnTable&) {
    let slot = table.fds.len;
    table.fds.push(server::SOA_INVALID_FD);
    table.generations.push(1);
    table.timeout_ticks.push(server::SOA_INVALID_TICK);
    table.half_close_deadlines_ms.push(0);
    table.tx_stall_deadlines_ms.push(0);
    table.phase_deadlines_ms.push(0);
    table.leftover_lens.push(0);
    table.leftover_offs.push(-1);
    table.tls_ct_lens.push(0);
    table.tls_ct_offs.push(-1);
    table.tx_offs.push(-1);
    table.tx_caps.push(0);
    table.tx_lens.push(0);
    table.tx_write_armed.push(false);
    table.close_after_tx.push(false);
    table.is_ws.push(false);
    table.ws_slot_map.push(-1);
    table.proxy_verified.push(false);
    table.proxy_verified_gen.push(0);
    table.proxy_verified_conn.push(-1);
    table.proxy_verified_hash.push(0);
    table.sent_100_continue.push(false);
    table.tls_ep_map.push(-1);
    table.tls_alpn_is_h1.push(false);
    table.conn_slots.push(-1);
    table.is_h2.push(false);
    table.h2_slot_map.push(-1);
    table.has_tls.push(false);
    table.tls_slots.push(0xFFFF);
    table.tls_hs_map.push(-1);
    table.tls_sni_idx.push(-1);
    table.has_peer_ip.push(false);
    table.peer_ip_hashes.push(0);
    table.peer_ips.push([]);
    table.timer_links.push(server::SoATimerLink { .. });
    soa_free_mark_free(table, slot);
}

inline fn reset_soa_slot_io_state(table: server::SoAConnTable&, slot: i64) {
    guard slot >= 0 && slot < table.half_close_deadlines_ms.len && slot < table.tx_stall_deadlines_ms.len &&
        slot < table.phase_deadlines_ms.len && slot < table.leftover_lens.len && slot < table.leftover_offs.len &&
        slot < table.tls_ct_lens.len && slot < table.tls_ct_offs.len && slot < table.tx_offs.len &&
        slot < table.tx_caps.len && slot < table.tx_lens.len && slot < table.tx_write_armed.len &&
        slot < table.close_after_tx.len && slot < table.conn_slots.len else { return; }
    table.half_close_deadlines_ms[slot] = 0;
    table.tx_stall_deadlines_ms[slot] = 0;
    table.phase_deadlines_ms[slot] = 0;
    table.leftover_lens[slot] = 0;
    table.leftover_offs[slot] = -1;
    table.tls_ct_lens[slot] = 0;
    table.tls_ct_offs[slot] = -1;
    table.tx_offs[slot] = -1;
    table.tx_caps[slot] = 0;
    table.tx_lens[slot] = 0;
    table.tx_write_armed[slot] = false;
    table.close_after_tx[slot] = false;
    table.conn_slots[slot] = -1;
}

inline fn reset_soa_slot_tls_and_peer(table: server::SoAConnTable&, slot: i64) {
    guard slot >= 0 && slot < table.is_h2.len && slot < table.h2_slot_map.len && slot < table.has_tls.len &&
        slot < table.tls_slots.len && slot < table.tls_hs_map.len && slot < table.tls_sni_idx.len &&
        slot < table.is_ws.len && slot < table.ws_slot_map.len && slot < table.proxy_verified.len &&
        slot < table.proxy_verified_gen.len && slot < table.proxy_verified_conn.len &&
        slot < table.proxy_verified_hash.len &&
        slot < table.sent_100_continue.len && slot < table.tls_ep_map.len &&
        slot < table.tls_alpn_is_h1.len &&
        slot < table.has_peer_ip.len && slot < table.peer_ip_hashes.len &&
        slot < table.peer_ips.len else { return; }
    table.is_h2[slot] = false;
    table.h2_slot_map[slot] = -1;
    table.has_tls[slot] = false;
    table.tls_slots[slot] = 0xFFFF;
    table.tls_hs_map[slot] = -1;
    let sni_idx = table.tls_sni_idx[slot] as i64;
    if sni_idx >= 0 && sni_idx < table.tls_snis.len {
        table.tls_snis[sni_idx].clear();
    }
    table.is_ws[slot] = false;
    table.ws_slot_map[slot] = -1;
    table.proxy_verified[slot] = false;
    table.proxy_verified_gen[slot] = 0;
    table.proxy_verified_conn[slot] = -1;
    table.proxy_verified_hash[slot] = 0;
    table.sent_100_continue[slot] = false;
    table.tls_ep_map[slot] = -1;
    table.tls_alpn_is_h1[slot] = false;
    table.has_peer_ip[slot] = false;
    table.peer_ip_hashes[slot] = 0;
    table.peer_ips[slot].clear();
}

inline fn reset_soa_slot_gen_and_fd(table: server::SoAConnTable&, slot: i64, fd: i64, timeout_tick: u8) {
    guard slot >= 0 && slot < table.generations.len && slot < table.fds.len else { return; }
    let next_gen = core::add_sat_u64(table.generations[slot], 1);
    table.generations[slot] = if next_gen > 0xFFFFFFFF || next_gen == 0 { 1 } else { next_gen as u32 };
    table.fds[slot] = fd;
    if fd > 0 {
        soa_free_mark_used(table, slot);
        soa_wheel_link(table, slot, timeout_tick);
        return;
    }
    soa_free_mark_free(table, slot);
    if slot < table.timeout_ticks.len {
        table.timeout_ticks[slot] = server::SOA_INVALID_TICK;
    }
}

// Resets all parallel SoA columns for `slot`.
inline fn reset_soa_slot_fields(table: server::SoAConnTable&, slot: i64, fd: i64, timeout_tick: u8) {
    soa_wheel_unlink(table, slot);
    reset_soa_slot_gen_and_fd(table, slot, fd, timeout_tick);
    reset_soa_slot_io_state(table, slot);
    reset_soa_slot_tls_and_peer(table, slot);
}

inline fn step_trim_soa_high_water_mark(table: server::SoAConnTable&) -> bool {
    guard table.count > 0 && table.count <= table.fds.len else { return false; }
    let last_idx = core::sub_sat_i64(table.count, 1);
    guard last_idx >= 0 && last_idx < table.fds.len && table.fds[last_idx] < 0 else { return false; }
    table.count = last_idx;
    return true;
}

inline fn trim_soa_high_water_mark(table: server::SoAConnTable&) {
    while table.count > 0 && step_trim_soa_high_water_mark(table) {}
}

inline fn peek_terminal_zero_chunk(incoming: const u8[:], cursor: i64&) -> bool {
    guard cursor < incoming.len else { return false; }
    var peek_cur = cursor;
    let next_sz, next_err = http::read_chunk_size_line(incoming, peek_cur);
    guard next_err == http::ChunkedDecodeError.None && next_sz == 0 else { return false; }
    guard http::parse_chunked_trailers(incoming, peek_cur) == http::ChunkedDecodeError.None else { return false; }
    cursor = peek_cur;
    return true;
}

inline fn feed_fixed_length_http_stream(consumer: server::HttpStreamConsumer&, incoming: const u8[:]) -> i64 {
    let remaining = core::sub_sat_i64(consumer.content_length, consumer.bytes_received);
    guard remaining > 0 else {
        consumer.is_finished = true;
        return 0;
    }

    let chunk_len = min(incoming.len, remaining);
    consumer.bytes_received = core::add_sat_i64(consumer.bytes_received, chunk_len);
    if consumer.bytes_received >= consumer.content_length {
        consumer.is_finished = true;
    }
    return chunk_len;
}

// Extracts one chunk body slice and trailing CRLF starting at `cur`.
//
// Example:
//   incoming = "5\r\nhello\r\n", cur = 3, csize = 5
//   returns: data_slice = "hello", next_cur = 10, is_eof = false, ok = true
fn read_chunked_frame_body(
    incoming: const u8[:], cur: i64, csize: i64) -> const u8[:], i64, bool, bool {
    guard cur >= 0 && cur <= incoming.len && csize > 0 else { return "", -1, false, false; }
    let rest = incoming[cur..];
    let frame_len = core::add_sat_i64(csize, 2);
    let lf_i = core::add_sat_i64(csize, 1);
    guard frame_len <= rest.len else { return "", -1, true, false; }
    guard csize < rest.len && lf_i > 0 && lf_i < rest.len &&
        rest[csize] == '\r' && rest[lf_i] == '\n' else { return "", -1, false, false; }
    return rest[..csize], core::add_sat_i64(cur, frame_len), false, true;
}

// Steps one frame of a chunked HTTP stream at `cursor`, returning `(data_slice, has_data, is_last, ok)`.
// On partial input (`UnexpectedEof`), returns `has_data = false, is_last = false, ok = true` and leaves `cursor`
// at the start of the incomplete chunk.
//
// Example:
//   incoming = "5\r\nhello\r\n0\r\n\r\n", cursor = 0
//   returns: data_slice = "hello", has_data = true, is_last = true, ok = true, cursor = 15
fn step_chunked_http_stream_frame(
    consumer: server::HttpStreamConsumer&,
    incoming: const u8[:],
    cursor:   i64&,
) -> const u8[:], bool, bool, bool {
    let chunk_start = cursor;
    let chunk_size, line_err = http::read_chunk_size_line(incoming, cursor);
    if line_err != http::ChunkedDecodeError.None || chunk_size > (server::MAX_SERVER_BODY_LIMIT as u64) {
        cursor = chunk_start;
        return "", false, false, line_err == http::ChunkedDecodeError.UnexpectedEof;
    }
    if chunk_size == 0 {
        let tr_err = http::parse_chunked_trailers(incoming, cursor);
        if tr_err != http::ChunkedDecodeError.None {
            cursor = chunk_start;
            return "", false, false, tr_err == http::ChunkedDecodeError.UnexpectedEof;
        }
        consumer.is_finished = true;
        return "", false, true, true;
    }
    let csize = chunk_size as i64;
    let data_slice, next_cur, is_eof, ok_body = read_chunked_frame_body(incoming, cursor, csize);
    let next_received = core::add_sat_i64(consumer.bytes_received, csize);
    guard ok_body && next_received <= server::MAX_SERVER_BODY_LIMIT else {
        cursor = chunk_start;
        return "", false, false, is_eof;
    }
    cursor = next_cur;
    consumer.bytes_received = next_received;
    let finished_now = peek_terminal_zero_chunk(incoming, cursor);
    if finished_now {
        consumer.is_finished = true;
    }
    return data_slice, true, finished_now, true;
}

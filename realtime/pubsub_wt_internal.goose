// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === SSE, TopicTree Pub/Sub & WebTransport Internal Helpers ===
//
// Module map:
//   SSE       -> sse_process_line / sse_clean_token_len / sse_format_data_lines
//   TopicTree -> find_topic_bucket / get_or_create_topic_bucket / deliver_subscriber_wire
//   WebTrans  -> {read,write}_varint / route_{existing,new}_stream / close_session_streams
//
// Usage:
//   let val, ok = realtime_internal::read_varint(wire, idx);
//   let b, found = realtime_internal::find_topic_bucket(tree, "sensors/+/temp");

// Internal helpers for Server-Sent Events, TopicTree pub/sub, and WebTransport.
namespace wing_realtime_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core;
import rfc.ws;
import rfc.h3_quic;
import net.tcp;
import net.transport;
import .internal;
import .sse;
import .topic_tree;
import .websocket;
import .webtransport;

namespace core = wing_core;
namespace net = wing_net;
namespace realtime = wing_realtime;
namespace rfc = wing_rfc;

// ---- SSE Internal Helpers (W3C EventSource) ------------------------------

const SSE_MAX_DATA_LEN: i64 = 65536;
const SSE_MAX_LINE_LEN: i64 = 66560;

// Parses an SSE retry milliseconds field value.
//
// Example:
//   field_val = "3000"
//   returns: 3000, true
fn parse_sse_retry(field_val: const u8[:]) -> u32, bool {
    guard field_val.len > 0 else { return 0, false; }
    var num: u32 = 0;
    for b in field_val {
        guard goose_core::is_ascii_digit(b) else { return 0, false; }
        let digit = (b - '0') as u32;
        num = if num > (0xFFFFFFFF - digit) / 10 { 0xFFFFFFFF } else { num * 10 + digit };
    }
    return num, true;
}

// Invariant(sse-pending-id-commit): Stages id: into pending_id (rejecting NUL) and commits to
// last_event_id only in sse_dispatch_event; removing persists IDs from discarded EOF events.
fn sse_process_field(
    p:          realtime::SseParser&,
    field_name: const u8[:],
    field_val:  const u8[:],
) {
    if field_name == "event" {
        let copy_len = min(field_val.len, p.cur_event.cap);
        guard copy_len >= 0 && copy_len <= field_val.len else { return; }
        let _ = p.cur_event.try_set(field_val[..copy_len]);
    } else if field_name == "data" {
        if p.has_data && p.cur_data.len < SSE_MAX_DATA_LEN {
            let _ = p.cur_data.try_push('\n');
        }
        p.has_data = true;
        let rem = goose_core::sub_sat_i64(SSE_MAX_DATA_LEN, p.cur_data.len);
        let copy_len = min(field_val.len, rem);
        if copy_len > 0 && copy_len <= field_val.len {
            let _ = p.cur_data.try_append(field_val[..copy_len]);
        }
    } else if field_name == "id" {
        // Must not contain NUL byte (W3C EventSource §9.2.6)
        if !field_val.contains_byte(0) {
            let copy_len = min(field_val.len, p.pending_id.cap);
            guard copy_len >= 0 && copy_len <= field_val.len else { return; }
            let _ = p.pending_id.try_set(field_val[..copy_len]);
            p.has_pending_id = true;
        }
    } else if field_name == "retry" {
        let num, ok = parse_sse_retry(field_val);
        if ok {
            p.retry_ms = num;
        }
    }
}

fn sse_dispatch_event<E>(p: realtime::SseParser&, out_events: E&) {
    if p.has_pending_id {
        let _ = p.last_event_id.try_set(p.pending_id[..]);
        p.pending_id.clear();
        p.has_pending_id = false;
    }
    guard p.has_data else {
        p.cur_event.clear();
        return;
    }
    var ev = realtime::SseEvent {
        retry_ms: p.retry_ms,
        is_valid: true,
        ..
    };
    if p.cur_event.len > 0 {
        let _ = ev.event.try_set(p.cur_event[..]);
    } else {
        let _ = ev.event.try_set("message");
    }
    let _ = ev.data.try_set(p.cur_data[..]);
    let _ = ev.id.try_set(p.last_event_id[..]);

    p.cur_event.clear();
    p.cur_data.clear();
    p.has_data = false;
    let _ = out_events.try_push(ev);
}

fn sse_process_line<E>(p: realtime::SseParser&, out_events: E&) {
    var line = p.line_buf[..];

    // W3C EventSource §9.2.5: One leading U+FEFF BOM (0xEF 0xBB 0xBF) must be stripped if present
    if !p.bom_checked {
        p.bom_checked = true;
        if line.len >= 3 && line[0] == 0xEF && line[1] == 0xBB && line[2] == 0xBF {
            line = line[3..];
        }
    }

    // Empty line indicates event boundary (W3C Section 6 / §9.2.6: dispatch the event)
    if line.len == 0 {
        sse_dispatch_event(p, out_events);
        return;
    }

    if line[0] == ':' {
        return;
    }

    // Split on first colon separating field name from value (W3C EventSource §9.2.6)
    let field_name, raw_val, has_colon = line.split_once_byte(':');
    if has_colon {
        let field_val = if raw_val.len > 0 && raw_val[0] == ' ' { raw_val[1..] } else { raw_val };
        sse_process_field(p, field_name, field_val);
    } else {
        sse_process_field(p, line, "");
    }
}

// Scans for the first ASCII control byte (0x00..0x1F or 0x7F) in an SSE header token.
//
// Example:
//   s = "id-42\r\ninjected"
//   returns: 5
fn sse_clean_token_len(s: const u8[:]) -> i64 {
    for i in s.len {
        if s[i] < 0x20 || s[i] == 0x7F {
            return i;
        }
    }
    return s.len;
}

fn sse_format_data_lines<B>(out: B&, data: const u8[:]) -> bool {
    let n = data.len;
    var start: i64 = 0;
    var i:     i64 = 0;
    while i < n {
        guard i >= 0 && i < data.len else { break; }
        if data[i] == '\r' || data[i] == '\n' {
            guard start >= 0 && start <= i && i <= data.len else { return false; }
            let seg = data[start..i];
            guard out.try_append("data: ") &&
                out.try_append(seg) &&
                out.try_push('\n') else {
                return false;
            }
            let next_i = i + 1;
            if data[i] == '\r' && next_i < n && data[next_i] == '\n' {
                i = next_i + 1;
            } else {
                i = next_i;
            }
            start = i;
        } else {
            i += 1;
        }
    }
    return out.try_append("data: ") && out.try_append(data[start..]) && out.try_push('\n');
}

// ---- TopicTree Internal Helpers (OASIS MQTT v5.0 §4.7) -------------------

const TOPIC_TREE_MAX_BUCKETS:           i64 = 256;
const TOPIC_TREE_MAX_SUBSCRIPTIONS:     i64 = 4096;
const TOPIC_PALETTE_CAP:                i64 = 64;
const TOPIC_MAX_SUBSCRIBERS_PER_BUCKET: i32 = 512;

// Outcome of recording a subscriber file descriptor in the per-publish batch deduplication set.
enum BatchSeenResult {
    // Descriptor was not yet seen and was recorded in the seen set.
    Added,
    // Descriptor was already present in the seen set; skip duplicate palette enqueue.
    AlreadySeen,
    // Descriptor was invalid (`<= 0`), out of `seen_mask` range, or `seen_fds` was full.
    // `queue_subscriber_batch` returns `false`, so callers skip this subscriber and keep earlier
    // enqueues from the same batch.
    CapacityExceeded,
}

// Scans forward from `start` until '/' or end of slice (OASIS MQTT v5.0 §4.7).
//
// Example:
//   raw = "sensors/temp", start = 0
//   returns: 7
fn scan_topic_segment_end(raw: const u8[:], start: i64) -> i64 {
    let n = raw.len;
    var next = max(start, 0);
    while next < n && raw[next] != '/' {
        next += 1;
    }
    return next;
}

inline fn is_valid_wildcard_char(pattern: const u8[:], i: i64, b: u8) -> bool {
    guard b != 0 && i >= 0 && i < pattern.len else { return false; }
    if b == '#' {
        guard i == goose_core::sub_sat_i64(pattern.len, 1) else { return false; }
        if i > 0 {
            let prev_i = goose_core::sub_sat_i64(i, 1);
            guard prev_i >= 0 && prev_i < pattern.len && pattern[prev_i] == '/' else { return false; }
        }
        return true;
    }
    if b == '+' {
        if i > 0 {
            let prev_i = goose_core::sub_sat_i64(i, 1);
            guard prev_i >= 0 && prev_i < pattern.len && pattern[prev_i] == '/' else { return false; }
        }
        let next_i = goose_core::add_sat_i64(i, 1);
        if next_i >= 0 && next_i < pattern.len {
            guard pattern[next_i] == '/' else { return false; }
        }
    }
    return true;
}

inline fn compute_topic_first_seg_hash(s: const u8[:]) -> u32 {
    let seg_end = scan_topic_segment_end(s, 0);
    guard seg_end >= 0 && seg_end <= s.len else { return 0; }
    let seg = s[..seg_end];
    if seg == "+" || seg == "#" {
        return 0;
    }
    return core::fnv1a_32(seg);
}

inline fn does_bucket_match_topic(
    b_entry:    const realtime::TopicBucket&,
    topic:      const u8[:],
    t_hash:     u32,
    t_seg_hash: u32,
) -> bool {
    if !b_entry.has_wildcard {
        return b_entry.pattern_hash == t_hash && b_entry.topic_pattern[..] == topic;
    }
    if b_entry.first_seg_hash != 0 && b_entry.first_seg_hash != t_seg_hash {
        return false;
    }
    return realtime::match_topic(b_entry.topic_pattern[..], topic);
}

// Finds the index of a bucket matching the given topic pattern.
//
// Example:
//   pattern = "chat/general"
//   returns: idx = 0, ok = true (or 0, false if not found)
fn find_topic_bucket(tree: const realtime::TopicTree&, pattern: const u8[:]) -> i32, bool {
    let p_hash = core::fnv1a_32(pattern);
    for &b_entry, i in tree.buckets {
        if b_entry.in_use && b_entry.pattern_hash == p_hash && b_entry.topic_pattern[..] == pattern {
            return i as i32, true;
        }
    }
    return 0, false;
}

// Allocates or retrieves a topic bucket for the given pattern.
fn get_or_create_topic_bucket(tree: realtime::TopicTree&, pattern: const u8[:]) -> i32, bool {
    guard realtime::is_valid_topic_filter(pattern) else { return 0, false; }

    let existing, found = find_topic_bucket(tree, pattern);
    if found {
        return existing, true;
    }

    let p_hash = core::fnv1a_32(pattern);
    let seg_hash = compute_topic_first_seg_hash(pattern);
    for &b_entry, i in tree.buckets {
        if !b_entry.in_use {
            let _ = b_entry.topic_pattern.try_set(pattern);
            b_entry.pattern_hash = p_hash;
            b_entry.first_seg_hash = seg_hash;
            b_entry.head_sub = -1;
            b_entry.subscriber_count = 0;
            b_entry.has_wildcard = pattern.contains_byte('+') || pattern.contains_byte('#');
            b_entry.in_use = true;
            tree.active_buckets = min(tree.active_buckets, (TOPIC_TREE_MAX_BUCKETS as i32) - 1) + 1;
            return i as i32, true;
        }
    }

    return 0, false;
}

fn is_subscribed_in_bucket(tree: const realtime::TopicTree&, b: i64, sock_fd: i64) -> bool {
    guard b >= 0 && b < tree.buckets.len else { return false; }
    var cur = tree.buckets[b].head_sub;
    while cur >= 0 {
        let cur_i64: i64 = cur;
        guard cur_i64 >= 0 && cur_i64 < tree.nodes.len else { break; }
        let node .= tree.nodes[cur_i64];
        if node.in_use && node.sock_fd == sock_fd {
            return true;
        }
        cur = node.next_sub;
    }
    return false;
}

fn unlink_drainable_node(tree: realtime::TopicTree&, node_idx: i32) {
    guard node_idx >= 0 && node_idx < tree.nodes.len as i32 else { return; }
    let n_i64 = node_idx as i64;
    let prev = tree.nodes[n_i64].prev_drainable;
    let next = tree.nodes[n_i64].next_drainable;

    let prev_i64: i64 = prev;
    let next_i64: i64 = next;
    if prev_i64 >= 0 && prev_i64 < tree.nodes.len {
        tree.nodes[prev_i64].next_drainable = next;
    }
    if next_i64 >= 0 && next_i64 < tree.nodes.len {
        tree.nodes[next_i64].prev_drainable = prev;
    }
    if tree.drainable_head == node_idx {
        tree.drainable_head = next;
    }
    tree.nodes[n_i64].prev_drainable = -1;
    tree.nodes[n_i64].next_drainable = -1;
}

fn link_drainable_head(tree: realtime::TopicTree&, cur: i32, c_i64: i64) {
    guard c_i64 >= 0 && c_i64 < tree.nodes.len else { return; }
    tree.nodes[c_i64].next_drainable = tree.drainable_head;
    tree.nodes[c_i64].prev_drainable = -1;
    let head_i64: i64 = tree.drainable_head;
    if head_i64 >= 0 && head_i64 < tree.nodes.len {
        tree.nodes[head_i64].prev_drainable = cur;
    }
    tree.drainable_head = cur;
}

fn migrate_drainable_queue_if_subscribed(
    tree:    realtime::TopicTree&,
    cur:     i32,
    cur_i64: i64,
    fd:      i64,
) {
    guard cur_i64 >= 0 && cur_i64 < tree.nodes.len else { return; }
    let raw_cnt: i64 = tree.nodes[cur_i64].num_message_indices;
    let count_i64 = min(raw_cnt, 32);
    unlink_drainable_node(tree, cur);
    tree.nodes[cur_i64].num_message_indices = 0;
    for i in tree.nodes.len {
        if i != cur_i64 && tree.nodes[i].in_use && tree.nodes[i].sock_fd == fd &&
            tree.nodes[i].num_message_indices == 0 {
            for m in count_i64 {
                guard m >= 0 && m < 32 && cur_i64 < tree.nodes.len else { break; }
                tree.nodes[i].message_indices[m] = tree.nodes[cur_i64].message_indices[m];
            }
            tree.nodes[i].num_message_indices = count_i64 as u8;
            link_drainable_head(tree, i as i32, i);
            return;
        }
    }
}

// Invariant(pubsub-unsub-migrate): Calls migrate_drainable_queue_if_subscribed before clearing a
// node; removing silently drops queued messages on partial wildcard unsubscribe.
fn release_subscription_node(
    tree: realtime::TopicTree&,
    b:    i64,
    prev: i32,
    cur:  i32,
) -> i32, i32 {
    let cur_i64: i64 = cur;
    guard cur_i64 >= 0 && cur_i64 < tree.nodes.len && b >= 0 && b < tree.buckets.len else {
        return -1, 0;
    }
    let fd = tree.nodes[cur_i64].sock_fd;
    let next = tree.nodes[cur_i64].next_sub;
    if prev < 0 {
        tree.buckets[b].head_sub = next;
    } else {
        let prev_i64: i64 = prev;
        guard prev_i64 >= 0 && prev_i64 < tree.nodes.len else { return next, 0; }
        tree.nodes[prev_i64].next_sub = next;
    }

    if tree.nodes[cur_i64].num_message_indices > 0 {
        migrate_drainable_queue_if_subscribed(tree, cur, cur_i64, fd);
    }

    guard cur_i64 < tree.nodes.len && b < tree.buckets.len else { return next, 0; }
    tree.nodes[cur_i64].in_use = false;
    tree.nodes[cur_i64].sock_fd = -1;
    tree.nodes[cur_i64].transport = net::Transport.Disconnected;
    tree.nodes[cur_i64].permessage_deflate = false;
    tree.nodes[cur_i64].buffered_amount = 0;
    tree.nodes[cur_i64].next_sub = -1;
    release_subscriber_backpressure_if_last(tree, fd);

    let old_cnt = tree.buckets[b].subscriber_count;
    tree.buckets[b].subscriber_count = goose_core::sub_sat_i64(old_cnt, 1) as i32;
    tree.active_subscriptions = goose_core::sub_sat_i64(tree.active_subscriptions, 1) as i32;
    return next, old_cnt;
}

fn reclaim_empty_bucket(tree: realtime::TopicTree&, b: i64) {
    guard b >= 0 && b < tree.buckets.len else { return; }
    if tree.buckets[b].subscriber_count <= 0 {
        tree.buckets[b].in_use = false;
        tree.buckets[b].head_sub = -1;
        tree.active_buckets = goose_core::sub_sat_i64(tree.active_buckets, 1) as i32;
    }
}

inline fn hash_fd_bucket(fd: i64) -> u64 {
    let u = fd as u64;
    return (u ^ (u >> 8)) & 255;
}

inline fn record_publish_stats(tree: realtime::TopicTree&, delivered: i64) {
    tree.total_publishes = goose_core::add_sat_u64(tree.total_publishes, 1);
    tree.total_messages_delivered = goose_core::add_sat_u64(tree.total_messages_delivered, delivered as u64);
}

const TOPIC_DEFAULT_MAX_BACKPRESSURE: u64 = 1048576;

inline fn transport_subscriber_id(tr: net::Transport) -> i64 {
    return match tr {
        Disconnected => 0,
        Tcp t => t.fd,
        Unix u => u.fd,
        Tls tls => tls.fd,
        TlsBackend tb => tb.fd,
        Udp u => u.fd,
        Virtual v => net::virtual_pipe_to_fd(v.pipe_slot, v.is_b_end),
        Mock m => 0x08000000 | (m.route_idx as i64),
    };
}

fn find_subscriber_endpoint_info(
    tree:    const realtime::TopicTree&,
    sock_fd: i64,
) -> net::Transport, bool, u64, u64, bool {
    for &node in tree.nodes {
        if node.in_use && node.sock_fd == sock_fd {
            return node.transport, node.permessage_deflate, node.buffered_amount, node.max_backpressure, true;
        }
    }
    return net::Transport.Disconnected, false, 0, TOPIC_DEFAULT_MAX_BACKPRESSURE, false;
}

fn sync_subscriber_buffered(tree: realtime::TopicTree&, sock_fd: i64, buffered: u64) {
    for &node in tree.nodes {
        if node.in_use && node.sock_fd == sock_fd {
            node.buffered_amount = buffered;
        }
    }
}

fn release_subscriber_backpressure_if_last(tree: realtime::TopicTree&, sock_fd: i64) {
    for &node in tree.nodes {
        if node.in_use && node.sock_fd == sock_fd {
            return;
        }
    }
    for &slot in tree.backpressure_slots {
        if slot.in_use && slot.sock_fd == sock_fd {
            slot.in_use = false;
            slot.sock_fd = -1;
            slot.pending.clear();
        }
    }
}

fn find_backpressure_slot(tree: realtime::TopicTree&, sock_fd: i64, create: bool) -> i64 {
    var free_idx: i64 = -1;
    for &slot, i in tree.backpressure_slots {
        if slot.in_use && slot.sock_fd == sock_fd {
            return i;
        }
        if !slot.in_use && free_idx < 0 {
            free_idx = i;
        }
    }
    guard create && free_idx >= 0 && free_idx < tree.backpressure_slots.len else {
        return -1;
    }
    tree.backpressure_slots[free_idx].in_use = true;
    tree.backpressure_slots[free_idx].sock_fd = sock_fd;
    tree.backpressure_slots[free_idx].pending.clear();
    return free_idx;
}

fn flush_subscriber_backpressure_slot(
    tree:    realtime::TopicTree&,
    sock_fd: i64,
    tr:      net::Transport,
) -> i64, bool {
    let slot_idx = find_backpressure_slot(tree, sock_fd, false);
    guard slot_idx >= 0 && slot_idx < tree.backpressure_slots.len else {
        return 0, true;
    }
    let bp .= tree.backpressure_slots[slot_idx];
    var off: i64 = 0;
    let total = bp.pending.len;
    while off >= 0 && off < total {
        guard total <= bp.pending.len else { break; }
        let n = tr.send(bp.pending[off..]);
        if n > 0 {
            off += min(n as i64, total - off);
        } else {
            break;
        }
    }
    if off > 0 && off <= bp.pending.len {
        bp.pending.compact_wire_buffer(off);
        let _, _, cur_buf, _, found = find_subscriber_endpoint_info(tree, sock_fd);
        if found {
            sync_subscriber_buffered(tree, sock_fd, goose_core::sub_sat_u64(cur_buf, off as u64));
        }
    }
    guard slot_idx >= 0 && slot_idx < tree.backpressure_slots.len else { return off, false; }
    let drained_all = tree.backpressure_slots[slot_idx].pending.len == 0;
    if drained_all {
        tree.backpressure_slots[slot_idx].in_use = false;
        tree.backpressure_slots[slot_idx].sock_fd = -1;
    }
    return off, drained_all;
}

fn queue_subscriber_tail(
    tree:    realtime::TopicTree&,
    sock_fd: i64,
    tail:    const u8[:],
    cur_buf: u64,
    max_bp:  u64,
) -> bool {
    let tail_u = tail.len as u64;
    if max_bp > 0 && (tail_u > max_bp || cur_buf > max_bp - tail_u) {
        tree.dropped_messages_count = goose_core::add_sat_u64(tree.dropped_messages_count, 1);
        return false;
    }
    let slot_idx = find_backpressure_slot(tree, sock_fd, true);
    guard slot_idx >= 0 && slot_idx < tree.backpressure_slots.len else {
        tree.dropped_messages_count = goose_core::add_sat_u64(tree.dropped_messages_count, 1);
        return false;
    }
    guard tree.backpressure_slots[slot_idx].pending.try_append(tail) else {
        tree.dropped_messages_count = goose_core::add_sat_u64(tree.dropped_messages_count, 1);
        return false;
    }
    sync_subscriber_buffered(tree, sock_fd, goose_core::add_sat_u64(cur_buf, tail_u));
    return true;
}

fn disconnect_desynced_subscriber(
    tree:    realtime::TopicTree&,
    sock_fd: i64,
) {
    let tr, _, _, _, found = find_subscriber_endpoint_info(tree, sock_fd);
    let bp_idx = find_backpressure_slot(tree, sock_fd, false);
    if bp_idx >= 0 && bp_idx < tree.backpressure_slots.len {
        tree.backpressure_slots[bp_idx].in_use = false;
        tree.backpressure_slots[bp_idx].sock_fd = -1;
        tree.backpressure_slots[bp_idx].pending.clear();
    }
    tree.dropped_messages_count = goose_core::add_sat_u64(tree.dropped_messages_count, 1);
    for b in tree.buckets.len {
        guard b >= 0 && b < tree.buckets.len else { break; }
        guard tree.buckets[b].in_use else { continue; }
        var prev: i32 = -1;
        var cur:  i32 = tree.buckets[b].head_sub;
        while cur >= 0 {
            let cur_i = cur as i64;
            guard cur_i >= 0 && cur_i < tree.nodes.len else { break; }
            if tree.nodes[cur_i].in_use && tree.nodes[cur_i].sock_fd == sock_fd {
                var _drop_cnt: i32 = 0;
                cur, _drop_cnt = release_subscription_node(tree, b, prev, cur);
                continue;
            }
            prev = cur;
            cur = tree.nodes[cur_i].next_sub;
        }
        reclaim_empty_bucket(tree, b);
    }
    if found && net::is_connected(tr) {
        var tr_c = tr;
        tr_c.close();
    }
}

fn deliver_subscriber_wire(
    tree:    realtime::TopicTree&,
    sock_fd: i64,
    wire:    const u8[:],
) -> bool {
    guard wire.len > 0 else { return false; }
    let tr, _, cur_buf_0, max_bp, found = find_subscriber_endpoint_info(tree, sock_fd);
    guard found && net::is_connected(tr) else { return false; }

    let flushed_bytes, flushed = flush_subscriber_backpressure_slot(tree, sock_fd, tr);
    let _, _, cur_buf, _, _ = find_subscriber_endpoint_info(tree, sock_fd);
    if !flushed {
        if queue_subscriber_tail(tree, sock_fd, wire, cur_buf, max_bp) {
            return true;
        }
        if flushed_bytes > 0 {
            disconnect_desynced_subscriber(tree, sock_fd);
        }
        return false;
    }
    let wire_u = wire.len as u64;
    if max_bp > 0 && (wire_u > max_bp || cur_buf > max_bp - wire_u) {
        tree.dropped_messages_count = goose_core::add_sat_u64(tree.dropped_messages_count, 1);
        return false;
    }
    let wire_n = wire.len;
    var off: i64 = 0;
    while off >= 0 && off < wire_n {
        let n = tr.send(wire[off..]);
        if n > 0 {
            off += min(n as i64, wire.len - off);
            continue;
        }
        if n == -2 && queue_subscriber_tail(tree, sock_fd, wire[off..], cur_buf, max_bp) {
            return true;
        }
        if off > 0 || n != -2 {
            disconnect_desynced_subscriber(tree, sock_fd);
        }
        return false;
    }
    return true;
}

// Defense(pubsub-palette-active-len): Checks msg_idx < tree.palette_len in addition to array
// length so stale slots beyond active palette entries cannot be transmitted.
fn send_palette_message(
    tree:     realtime::TopicTree&,
    fd:       i64,
    use_comp: bool,
    msg_idx:  i64,
) -> bool {
    guard msg_idx >= 0 && msg_idx < tree.palette_len && msg_idx < tree.palette.len else {
        return false;
    }
    let pe .= tree.palette[msg_idx];
    let has_c = pe.has_compressed;
    if use_comp && has_c {
        var buf: u8[..4096] = [];
        guard buf.try_set(pe.compressed_wire[..]) else { return false; }
        return deliver_subscriber_wire(tree, fd, buf[..]);
    }
    var buf: u8[..4096] = [];
    guard buf.try_set(pe.wire[..]) else { return false; }
    return deliver_subscriber_wire(tree, fd, buf[..]);
}

fn flush_node_palette_messages(
    tree:  realtime::TopicTree&,
    n_i64: i64,
    fd:    i64,
    count: i64,
) -> i64 {
    guard n_i64 >= 0 && n_i64 < tree.nodes.len else { return 0; }
    let eff_count = min(count, 32);
    let use_comp = tree.nodes[n_i64].permessage_deflate;
    var idxs: u16[32] = [0; 32];
    for m in eff_count {
        guard m >= 0 && m < 32 else { break; }
        idxs[m] = tree.nodes[n_i64].message_indices[m];
    }
    var sent_total: i64 = 0;
    for i in eff_count {
        guard i >= 0 && i < 32 else { break; }
        if send_palette_message(tree, fd, use_comp, idxs[i]) {
            sent_total += 1;
        }
    }
    return sent_total;
}

fn check_and_mark_batch_seen(
    fd:        i64,
    seen_fds:  i64[..512]&,
    seen_mask: u64[4]&,
) -> BatchSeenResult {
    guard fd > 0 else { return BatchSeenResult.CapacityExceeded; }
    let h = hash_fd_bucket(fd);
    let word_idx = (h >> 6) as i64;
    guard word_idx >= 0 && word_idx < seen_mask.len else { return BatchSeenResult.CapacityExceeded; }
    let bit = goose_core::shl_sat_u64(1, (h & 63) as u32);

    if (seen_mask[word_idx] & bit) == 0 {
        guard seen_fds.try_push(fd) else { return BatchSeenResult.CapacityExceeded; }
        seen_mask[word_idx] |= bit;
        return BatchSeenResult.Added;
    }

    for s_fd in seen_fds {
        if s_fd == fd {
            return BatchSeenResult.AlreadySeen;
        }
    }
    guard seen_fds.try_push(fd) else { return BatchSeenResult.CapacityExceeded; }
    return BatchSeenResult.Added;
}

fn find_drainable_node_for_fd(
    tree:     const realtime::TopicTree&,
    fd:       i64,
    fallback: i32,
) -> i32 {
    var d_cur = tree.drainable_head;
    while d_cur >= 0 {
        let d_i64: i64 = d_cur;
        guard d_i64 >= 0 && d_i64 < tree.nodes.len else { break; }
        let node .= tree.nodes[d_i64];
        if node.in_use && node.sock_fd == fd {
            return d_cur;
        }
        d_cur = node.next_drainable;
    }
    return fallback;
}

// Invariant(pubsub-batch-fifo): Routes all batch indices for a subscriber fd onto its existing
// drainable node via find_drainable_node_for_fd; removing splits queues across wildcard nodes and
// breaks FIFO order.
fn queue_subscriber_batch(
    tree:      realtime::TopicTree&,
    cur:       i32,
    msg_idx:   i64,
    sender_fd: i64,
    seen_fds:  i64[..512]&,
    seen_mask: u64[4]&,
) -> bool {
    let raw_i64: i64 = cur;
    guard raw_i64 >= 0 && raw_i64 < tree.nodes.len else { return false; }
    guard tree.nodes[raw_i64].in_use && tree.nodes[raw_i64].sock_fd != sender_fd else { return false; }
    let fd = tree.nodes[raw_i64].sock_fd;

    let seen_res = check_and_mark_batch_seen(fd, seen_fds, seen_mask);
    guard seen_res != BatchSeenResult.CapacityExceeded else { return false; }
    var already_queued = seen_res == BatchSeenResult.AlreadySeen;

    let c_i64: i64 = find_drainable_node_for_fd(tree, fd, cur);
    guard c_i64 >= 0 && c_i64 < tree.nodes.len else { return false; }
    let num: i64 = tree.nodes[c_i64].num_message_indices;
    if num > 0 {
        let last_idx = goose_core::sub_sat_i64(num, 1);
        if last_idx >= 0 && last_idx < 32 && tree.nodes[c_i64].message_indices[last_idx] == (msg_idx as u16) {
            already_queued = true;
        }
    }

    guard !already_queued else { return false; }

    if tree.nodes[c_i64].num_message_indices >= 32 {
        tree.drain_subscriber(c_i64 as i32);
    }

    guard c_i64 < tree.nodes.len && tree.nodes[c_i64].in_use else { return false; }
    let cur_num: i64 = tree.nodes[c_i64].num_message_indices;
    guard cur_num >= 0 && cur_num < 32 else { return false; }
    tree.nodes[c_i64].message_indices[cur_num] = msg_idx as u16;
    tree.nodes[c_i64].num_message_indices = goose_core::add_sat_i64(cur_num, 1) as u8;

    if tree.nodes[c_i64].num_message_indices == 1 {
        link_drainable_head(tree, c_i64 as i32, c_i64);
    }
    return true;
}

inline fn find_retained_slot_for_topic(
    tree:  const realtime::TopicTree&,
    topic: const u8[:],
) -> i64 {
    var free_slot: i64 = -1;
    for i in tree.retained.len {
        let entry .= tree.retained[i];
        if entry.active && entry.topic[..] == topic {
            return i;
        }
        if !entry.active && free_slot < 0 {
            free_slot = i;
        }
    }
    return free_slot;
}

inline fn enqueue_retained_to_subscriber(
    tree:      realtime::TopicTree&,
    sub_fd:    i64,
    payload:   const u8[:],
    is_binary: bool,
) {
    var node_idx: i32 = -1;
    for &n_entry, i in tree.nodes {
        if n_entry.in_use && n_entry.sock_fd == sub_fd {
            node_idx = i as i32;
            break;
        }
    }
    guard node_idx >= 0 else { return; }

    if tree.palette_len >= (tree.palette.cap as i32) {
        tree.drain();
    }

    let msg_idx: i64 = tree.palette_len;
    guard msg_idx >= 0 && msg_idx < tree.palette.len else { return; }
    let pal .= tree.palette[msg_idx];
    pal.wire.clear();
    pal.compressed_wire.clear();
    pal.has_compressed = false;
    let opcode = if is_binary { rfc::WS_OPCODE_BINARY } else { rfc::WS_OPCODE_TEXT };
    let no_mask: u8[4] = [0, 0, 0, 0];
    realtime::encode_ws_frame(pal.wire, opcode, payload, false, no_mask, true);
    tree.palette_len = (goose_core::add_sat_i64(msg_idx, 1)) as i32;

    var seen_fds:  i64[..512] = [];
    var seen_mask: u64[4]     = [0, 0, 0, 0];
    let _ = queue_subscriber_batch(tree, node_idx, msg_idx, -1, seen_fds, seen_mask);
}

// Appends a socket descriptor to `out_fds` if not previously recorded in bitmask or array.
// Returns `(count: i32, ok: bool)` with `ok = false` when `out_fds` reaches its 512-subscriber capacity.
fn add_distinct_subscriber(out_fds: i64[..512]&, seen_mask: u64[4]&, fd: i64) -> i32, bool {
    guard fd > 0 else { return out_fds.len as i32, false; }
    let h = hash_fd_bucket(fd);
    let word_idx = (h >> 6) as i64;
    guard word_idx >= 0 && word_idx < seen_mask.len else { return out_fds.len as i32, false; }
    let bit = goose_core::shl_sat_u64(1, (h & 63) as u32);

    if (seen_mask[word_idx] & bit) == 0 {
        guard out_fds.try_push(fd) else { return out_fds.len as i32, false; }
        seen_mask[word_idx] |= bit;
        return out_fds.len as i32, true;
    }

    for d_fd in out_fds {
        if d_fd == fd { return out_fds.len as i32, true; }
    }
    guard out_fds.try_push(fd) else { return out_fds.len as i32, false; }
    return out_fds.len as i32, true;
}

// ---- WebTransport Internal Helpers (draft-16 & RFC 9000) -----------------

struct WebTransportDemuxHeader {
    kind:       realtime::WebTransportStreamKind = realtime::WebTransportStreamKind.Unknown,
    session_id: u64                              = 0,
    header_len: i64                              = 0,
}

fn write_varint<B>(out: B&, val: u64) {
    guard val <= 0x3FFFFFFFFFFFFFFF else { return; }
    if val <= 63 {
        out.push(val as u8);
    } else if val <= 16383 {
        out.push((0x40 | ((val >> 8) & 0x3F)) as u8);
        out.push((val & 0xFF) as u8);
    } else if val <= 1073741823 {
        out.push((0x80 | ((val >> 24) & 0x3F)) as u8);
        out.push(((val >> 16) & 0xFF) as u8);
        out.push(((val >> 8) & 0xFF) as u8);
        out.push((val & 0xFF) as u8);
    } else {
        out.push((0xC0 | ((val >> 56) & 0x3F)) as u8);
        out.push(((val >> 48) & 0xFF) as u8);
        out.push(((val >> 40) & 0xFF) as u8);
        out.push(((val >> 32) & 0xFF) as u8);
        out.push(((val >> 24) & 0xFF) as u8);
        out.push(((val >> 16) & 0xFF) as u8);
        out.push(((val >> 8) & 0xFF) as u8);
        out.push((val & 0xFF) as u8);
    }
}

// RFC 9000 Section 2.1: Stream Types and Identifiers - Client-initiated bidirectional stream IDs have low bits 0x00.
inline fn is_valid_webtransport_session_id(session_id: u64) -> bool {
    return session_id <= rfc::QUIC_VARINT_MAX && (session_id & 0x03) == 0;
}

// draft-ietf-webtrans-overview Section 4.2: Bidirectional Streams - WebTransport Stream Header Demux
// Demuxes a WebTransport stream header from incoming QUIC stream wire bytes.
//
// Example:
//   wire = [0x40, 0x54, 0x10], is_bidi = false
//   returns: WebTransportDemuxHeader { kind: Unidirectional, session_id: 16, header_len: 3 }, ok = true
fn demux_webtransport_stream_header(
    wire:    const u8[:],
    is_bidi: bool,
) -> WebTransportDemuxHeader, bool {
    if is_bidi {
        let bidi, ok = realtime::decode_webtransport_bidi_stream_header(wire);
        guard ok else { return WebTransportDemuxHeader { .. }, false; }
        return WebTransportDemuxHeader {
            kind:       realtime::WebTransportStreamKind.Bidirectional,
            session_id: bidi.session_id,
            header_len: bidi.header_len,
        }, true;
    }

    let uni, ok = realtime::decode_webtransport_uni_stream_header(wire);
    guard ok else { return WebTransportDemuxHeader { .. }, false; }
    return WebTransportDemuxHeader {
        kind:       realtime::WebTransportStreamKind.Unidirectional,
        session_id: uni.session_id,
        header_len: uni.header_len,
    }, true;
}

fn find_stream_route_index(demuxer: const realtime::WebTransportDemuxer&, stream_id: u64) -> i64, bool {
    for &r, i in demuxer.streams {
        if r.stream_id == stream_id && r.is_open {
            return i, true;
        }
    }
    return -1, false;
}

fn find_session_entry_index(demuxer: const realtime::WebTransportDemuxer&, session_id: u64) -> i64, bool {
    for &s, i in demuxer.sessions {
        if s.session_id == session_id {
            return i, true;
        }
    }
    return -1, false;
}

fn close_session_streams(demuxer: realtime::WebTransportDemuxer&, session_id: u64) {
    for &r in demuxer.streams {
        if r.session_id == session_id {
            r.is_open = false;
        }
    }
}

inline fn is_session_routable(state: realtime::WebTransportSessionState) -> bool {
    return state == realtime::WebTransportSessionState.Active ||
           state == realtime::WebTransportSessionState.Draining;
}

fn record_new_stream_route(
    demuxer:         realtime::WebTransportDemuxer&,
    stream_id:       u64,
    session_id:      u64,
    kind:            realtime::WebTransportStreamKind,
    bytes_delivered: u64,
) -> bool {
    let route = realtime::WebTransportStreamRoute {
        stream_id:       stream_id,
        session_id:      session_id,
        kind:            kind,
        is_open:         true,
        bytes_delivered: bytes_delivered,
    };
    for &r in demuxer.streams {
        if !r.is_open {
            r = route;
            return true;
        }
    }
    return demuxer.streams.try_push(route);
}

fn route_existing_stream(
    demuxer:   realtime::WebTransportDemuxer&,
    route_idx: i64,
    wire:      const u8[:],
    fin:       bool,
    out:       realtime::WebTransportStreamPayload&,
) -> bool {
    guard route_idx >= 0 && route_idx < demuxer.streams.len else { return false; }
    let route .= demuxer.streams[route_idx];
    let sid = route.session_id;

    let s_idx, has_session = find_session_entry_index(demuxer, sid);
    guard has_session && s_idx >= 0 && s_idx < demuxer.sessions.len else {
        demuxer.dropped_frames = goose_core::add_sat_u64(demuxer.dropped_frames, 1);
        return false;
    }

    let sess .= demuxer.sessions[s_idx];
    guard is_session_routable(sess.state) else {
        demuxer.dropped_frames = goose_core::add_sat_u64(demuxer.dropped_frames, 1);
        return false;
    }

    sess.frames_received = goose_core::add_sat_u64(sess.frames_received, 1);
    if fin {
        route.is_open = false;
    }

    out.kind = route.kind;
    out.stream_id = route.stream_id;
    out.session_id = sid;
    out.payload = wire;
    out.fin = fin;

    sess.bytes_received = goose_core::add_sat_u64(sess.bytes_received, wire.len as u64);
    route.bytes_delivered = goose_core::add_sat_u64(route.bytes_delivered, wire.len as u64);
    demuxer.total_dispatched = goose_core::add_sat_u64(demuxer.total_dispatched, 1);
    return true;
}

fn route_new_stream(
    demuxer:   realtime::WebTransportDemuxer&,
    stream_id: u64,
    wire:      const u8[:],
    fin:       bool,
    out:       realtime::WebTransportStreamPayload&,
) -> bool {
    let is_bidi = (stream_id & 0x02) == 0;
    let hdr, ok_hdr = demux_webtransport_stream_header(wire, is_bidi);
    guard ok_hdr else {
        demuxer.dropped_frames = goose_core::add_sat_u64(demuxer.dropped_frames, 1);
        return false;
    }

    let s_idx, has_session = find_session_entry_index(demuxer, hdr.session_id);
    guard has_session && s_idx >= 0 && s_idx < demuxer.sessions.len else {
        demuxer.dropped_frames = goose_core::add_sat_u64(demuxer.dropped_frames, 1);
        return false;
    }

    let sess .= demuxer.sessions[s_idx];
    guard sess.state == realtime::WebTransportSessionState.Active else {
        demuxer.dropped_frames = goose_core::add_sat_u64(demuxer.dropped_frames, 1);
        return false;
    }

    let h_len = hdr.header_len;
    guard h_len >= 0 && h_len <= wire.len else { return false; }
    let payload = wire[h_len..];

    if !fin {
        guard record_new_stream_route(demuxer, stream_id, hdr.session_id, hdr.kind, payload.len as u64) else {
            demuxer.dropped_frames = goose_core::add_sat_u64(demuxer.dropped_frames, 1);
            return false;
        }
    }

    sess.streams_count = goose_core::add_sat_u32(sess.streams_count, 1);
    sess.frames_received = goose_core::add_sat_u64(sess.frames_received, 1);
    sess.bytes_received = goose_core::add_sat_u64(sess.bytes_received, payload.len as u64);

    out.kind = hdr.kind;
    out.stream_id = stream_id;
    out.session_id = hdr.session_id;
    out.payload = payload;
    out.fin = fin;

    demuxer.total_dispatched = goose_core::add_sat_u64(demuxer.total_dispatched, 1);
    return true;
}

// ---- Varint Reader (RFC 9000 Section 16) ---------------------------------

// Reads a variable-length integer (RFC 9000 Section 16).
// Advances `idx` past the consumed integer bytes; leaves `idx` unchanged on error.
//
// Example:
//   wire = [0x25], idx = 0
//   returns: 37, ok = true, idx = 1
fn read_varint(wire: const u8[:], idx: i64&) -> u64, bool {
    let start_idx = idx;
    guard start_idx >= 0 && start_idx < wire.len else { return 0, false; }
    let first = wire[start_idx];
    let prefix = first >> 6;
    let needed = goose_core::shl_sat_u64(1, prefix) as i64;
    guard needed >= 1 && needed <= wire.len - start_idx else { return 0, false; }
    let end_idx = start_idx + needed;
    guard start_idx <= end_idx && end_idx <= wire.len else { return 0, false; }
    let bytes = wire[start_idx..end_idx];

    var v = (first & 0x3F) as u64;
    for i in 1..bytes.len {
        v = (v << 8) | bytes[i];
    }
    idx = end_idx;
    return v, true;
}

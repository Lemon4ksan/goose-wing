// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Zero-allocation dual-slice waiter queue for connection pools.
// Separates consumer (head, head_pos) and producer (tail) cache lines to avoid false sharing.
// ============================================================================
// Dual-Slice Connection Waiter Queue (net/want_queue.goose)
// ----------------------------------------------------------------------------
//   consumer [head, head_pos] | 56 B pad | producer [tail]
//     -> push_want / pop_want / cancel_want / is_queue_empty
//
// Usage:
//   let ok = net::push_want(q, net::WantConn { req_id: 1, .. });
//   let item, popped = net::pop_want(q);
// ============================================================================
namespace wing_net;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core;
import .internal;
import .pool_internal;

namespace core = wing_core;
namespace net_internal = wing_net_internal;

struct WantConn {
    req_id:           u64  = 0,
    ready:            bool = false,
    cancelled:        bool = false,
    assigned_conn_id: i32  = -1,
    reused:           bool = false,
    err_code:         i32  = 0,
}

// Zero-reallocation dual-slice queue avoiding shifts during frequent push/pop operations.
struct WantQueue {
    head:          WantConn[..32] = [],
    head_pos:      i64            = 0,
    _pad_consumer: u8[56]         = [0; 56],
    tail:          WantConn[..32] = [],
}

fn queue_len(q: const WantQueue&) -> i64 {
    let head_remaining = goose_core::ct_max_i64(0, goose_core::sub_sat_i64(q.head.len, q.head_pos));
    return goose_core::add_sat_i64(head_remaining, q.tail.len);
}

fn is_queue_empty(q: const WantQueue&) -> bool {
    return q.queue_len() == 0;
}

// Appends a connection requirement to the tail slice.
fn push_want(q: WantQueue&, item: WantConn) -> bool {
    if q.tail.try_push(item) {
        return true;
    }
    net_internal::compact_want_queue(q);
    return q.tail.try_push(item);
}

fn pop_from_head(q: WantQueue&) -> WantConn, bool {
    var pos = if q.head_pos < 0 { 0 } else { q.head_pos };
    let head_len = q.head.len;
    while pos >= 0 && pos < head_len {
        guard pos >= 0 && pos < q.head.len else { break; }
        let item = q.head[pos];
        pos += 1;
        q.head_pos = pos;
        if !item.cancelled {
            return item, true;
        }
    }
    q.head_pos = pos;
    return WantConn { .. }, false;
}

// Pops the front item from the queue, promoting tail to head when head is exhausted.
fn pop_want(q: WantQueue&) -> WantConn, bool {
    let item, ok = pop_from_head(q);
    if ok {
        return item, true;
    }
    if q.tail.len > 0 {
        q.head.clear();
        for &t_item in q.tail {
            guard q.head.try_push(copy(t_item)) else { break; }
        }
        q.head_pos = 0;
        q.tail.clear();
        return pop_from_head(q);
    }
    return WantConn { .. }, false;
}

// Cancels a waiter by request ID and compacts cancelled entries.
fn cancel_want(q: WantQueue&, req_id: u64) -> bool {
    let head_pos = q.head_pos;
    if head_pos >= 0 && head_pos < q.head.len {
        for &item in q.head[head_pos..] {
            if item.req_id == req_id && !item.cancelled {
                item.cancelled = true;
                net_internal::compact_want_queue(q);
                return true;
            }
        }
    }
    for &item in q.tail {
        if item.req_id == req_id && !item.cancelled {
            item.cancelled = true;
            net_internal::compact_want_queue(q);
            return true;
        }
    }
    return false;
}

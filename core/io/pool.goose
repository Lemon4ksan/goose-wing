// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Generic zero-allocation intrusive freelist and intrusive FIFO queue primitives
// for protocol edge sessions (HTTP/2, HTTP/3, QUIC, proxy).
namespace wing_core;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";

// Allocates a non-zero wrapping generation ID from `counter` (post-increment, skips 0).
fn next_generation(counter: u64&) -> u64 {
    if counter == 0 {
        counter = 1;
    }
    let gen = counter;
    counter += 1;
    if counter == 0 {
        counter = 1;
    }
    return gen;
}

const POOL_FREE_TAIL_IDX: i64 = -3;

// Acquires a slot index from an intrusive single-linked freelist (`free_head` + `.next_idx`).
// Returns `-1` if `free_head` is out of bounds or appending would overflow `I`.
fn intrusive_acquire<T, I>(items: T[>..]&, free_head: I&) -> I {
    let head = free_head as i64;
    if head >= 0 {
        guard head < items.len else {
            free_head = -1;
            return -1;
        }
        let node .= items[head];
        let nxt_i = node.next_idx as i64;
        if nxt_i == POOL_FREE_TAIL_IDX || nxt_i < 0 || nxt_i >= items.len {
            free_head = -1;
        } else {
            free_head = node.next_idx;
        }
        node.next_idx = -1;
        return head as I;
    }
    let next_idx = items.len;
    guard next_idx >= 0 else { return -1; }
    let idx = next_idx as! I;
    guard (idx as i64) == next_idx && idx >= 0 else { return -1; }
    items.push(T { .. });
    return idx;
}

// Acquires a slot index from a bounded intrusive freelist (`free_head`, `live_count`, `.next_idx`).
// Enforces `max_live > 0`. Returns `-1` when quota is exhausted.
fn intrusive_acquire_bounded<T>(
    items:      T[>..]&,
    free_head:  i64&,
    live_count: i64&,
    max_live:   i64,
) -> i64 {
    if max_live > 0 && live_count >= max_live {
        return -1;
    }
    let idx = intrusive_acquire(items, free_head);
    guard idx >= 0 else { return -1; }
    live_count = goose_core::add_sat_i64(live_count, 1);
    return idx;
}

// Returns detached `idx` to the head of an intrusive single-linked freelist (`free_head` + `.next_idx`).
fn intrusive_release<T, I>(items: T[>..]&, free_head: I&, idx: I) {
    let slot = idx as i64;
    let head = free_head as i64;
    guard slot >= 0 && slot < items.len && (items[slot].next_idx as i64) == -1 else { return; }
    guard head >= 0 || head == -1 else { return; }
    if head >= 0 {
        guard head < items.len else { return; }
        let head_nxt = items[head].next_idx as i64;
        guard head_nxt == POOL_FREE_TAIL_IDX || (head_nxt >= 0 && head_nxt < items.len) else {
            return;
        }
        items[slot].next_idx = free_head;
    } else {
        items[slot].next_idx = -3;
    }
    free_head = idx;
}

const POOL_FIFO_TAIL_IDX: i64 = -2;

// Appends detached node `idx` to the tail of an intrusive FIFO queue (`head`, `tail`, `.next_idx`).
// Defense(pool-fifo-cycle): Marks queued tails with -2 instead of overloading -1 so duplicate
// enqueues (idx == tail, already-queued nodes, or cross-queue pushes) cannot form cycles.
fn fifo_push<T, I>(items: T[>..]&, head: I&, tail: I&, idx: I) {
    let slot = idx as i64;
    guard slot >= 0 && slot < items.len else { return; }
    guard (items[slot].next_idx as i64) == -1 && tail != idx else { return; }
    let t = tail as i64;
    if t >= 0 && t < items.len {
        guard (items[t].next_idx as i64) == POOL_FIFO_TAIL_IDX else { return; }
        items[t].next_idx = idx;
    } else {
        guard (head as i64) < 0 else { return; }
        head = idx;
    }
    items[slot].next_idx = -2;
    tail = idx;
}

// Pops and returns the head node index from an intrusive FIFO queue (`head`, `tail`, `.next_idx`),
// or `-1` when the queue is empty.
fn fifo_pop<T, I>(items: T[>..]&, head: I&, tail: I&) -> I {
    let slot = head as i64;
    guard slot >= 0 && slot < items.len else {
        head = -1;
        tail = -1;
        return -1;
    }
    let idx = head;
    let nxt = items[slot].next_idx;
    items[slot].next_idx = -1;
    let nxt_i = nxt as i64;
    guard nxt_i == POOL_FIFO_TAIL_IDX || (nxt_i >= 0 && nxt_i < items.len) else {
        head = -1;
        tail = -1;
        return idx;
    };
    if nxt_i >= 0 {
        head = nxt;
    } else {
        head = -1;
        tail = -1;
    }
    return idx;
}

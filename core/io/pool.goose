// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Generic zero-allocation slot pool, intrusive freelist, generation-handle lookup,
// and intrusive FIFO queue primitives for protocol edge sessions (HTTP/2, HTTP/3, QUIC, proxy).
namespace wing_core;

import std;
import core.math.arithmetic;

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

// Validates a generational handle (`slot_idx`, `generation`) against a grow-only slot arena
// whose elements expose `active: bool` and `generation: u64`. Returns `slot_idx` or `-1`.
fn lookup_gen_slot<T, H>(slots: const T[>..]&, handle: const H&) -> i64 {
    guard handle.generation != 0 && handle.slot_idx >= 0 && handle.slot_idx < slots.len else {
        return -1;
    }
    let slot .= slots[handle.slot_idx];
    guard slot.active && slot.generation == handle.generation else {
        return -1;
    }
    return handle.slot_idx;
}

// Acquires a slot index from a grow-only arena paired with a LIFO `free_ids` stack.
// Enforces `max_live > 0` without copying `T` onto the caller stack. Returns `-1` when full.
fn freelist_acquire<T>(items: T[>..]&, free_ids: i64[>..]&, max_live: i64 = 0) -> i64 {
    if max_live > 0 && sub_sat_i64(items.len, free_ids.len) >= max_live {
        return -1;
    }
    if free_ids.len > 0 {
        let idx = free_ids[sub_sat_i64(free_ids.len, 1)];
        free_ids.pop();
        return idx;
    }
    let idx = items.len;
    items.push(T { .. });
    return idx;
}

// Acquires a slot index from an intrusive single-linked freelist (`free_head` + `.next_idx`).
fn intrusive_acquire<T, I>(items: T[>..]&, free_head: I&) -> I {
    if free_head >= 0 {
        let idx = free_head;
        let node .= items[idx as i64];
        free_head = node.next_idx;
        node.next_idx = -1;
        return idx;
    }
    let idx = items.len as I;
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
    live_count = add_sat_i64(live_count, 1);
    return idx;
}

// Returns `idx` to the head of an intrusive single-linked freelist (`free_head` + `.next_idx`).
fn intrusive_release<T, I>(items: T[>..]&, free_head: I&, idx: I) {
    items[idx as i64].next_idx = free_head;
    free_head = idx;
}

// Appends node `idx` to the tail of an intrusive FIFO queue (`head`, `tail`, `.next_idx`).
fn fifo_push<T, I>(items: T[>..]&, head: I&, tail: I&, idx: I) {
    items[idx as i64].next_idx = -1;
    if tail >= 0 {
        items[tail as i64].next_idx = idx;
    } else {
        head = idx;
    }
    tail = idx;
}

// Pops and returns the head node index from an intrusive FIFO queue (`head`, `tail`, `.next_idx`),
// or `-1` when the queue is empty.
fn fifo_pop<T, I>(items: T[>..]&, head: I&, tail: I&) -> I {
    guard head >= 0 else { return -1; }
    let idx = head;
    let nxt = items[idx as i64].next_idx;
    items[idx as i64].next_idx = -1;
    head = nxt;
    if head < 0 {
        tail = -1;
    }
    return idx;
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// ============================================================================
// Nest O(1) Intrusive Generational Pool (core/io/nest.goose)
// ----------------------------------------------------------------------------
//   NestSlot<T>[:] + NestFreeState (lazy hw_mark / O(1) free_head stack)
//     -> nest_acquire{,_with<T, F>} / nest_arena_acquire{,_with<T, F>} -> NestHandle
//     -> nest_lookup / nest_begin_op{,_bit} / nest_begin_drain
//     -> nest_finish_op{,_bit} -> nest_reclaim{,_with<T, F>} -> free_head
//     -> nest_release{,_with<T, F>} (1-step Live -> Free when inflight == 0 && mask == 0)
//     -> nest_arena_trim (drop trailing Free slots, preserve next_gen, rebuild free_head)
//
//   NestFifo intrusive queue sharing `next_idx`:
//     -> nest_fifo_push / nest_fifo_pop / nest_fifo_unlink / nest_fifo_unlink_if<T, F>
//
//   next_idx dual use (disjoint by phase):
//     Free  -> singly-linked intrusive freelist rooted at NestFreeState.free_head
//     Live/Draining/Ready -> -1 (detached), -2 (FIFO tail), >= 0 (FIFO next node)
//
// Invariant(nest-aba-safety):
//   * Every handle op verifies `h.generation != 0`, bounds on `h.slot_idx`, and
//     `slot.molt.generation == h.generation` before touching slot state.
//   * Reclaim runs `molt_reclaim` (advancing `slot.molt.generation`) and rejects
//     slots whose `next_idx != -1` (including queued FIFO tails marked `-2`),
//     then runs `F(&slot.value)` or `default<T>()` before pushing onto `free_head`.
//
// Usage:
//   var slots = [core::NestSlot<i64> { .. }; 16];
//   var fs = core::NestFreeState { .. };
//   let h, ok = core::nest_acquire(slots[..], fs, 42);
//   let _ = core::nest_begin_drain(slots[..], h); let _ = core::nest_reclaim(slots[..], fs, h);
//
// Non-goals: locking, crypto imports, global `root struct` instances.
// ============================================================================
namespace wing_core;

import std;
import .molt;

const NEST_INVALID_IDX: i32 = -1;
const NEST_FIFO_TAIL:   i32 = -2;
const NEST_MAX_SLOTS:   i32 = 0x7FFFFFFF;

// Generational handle referencing one slot inside a `NestSlot<T>` slice or arena (16 B).
struct NestHandle {
    slot_idx:   i64 = -1,
    generation: u64 = 0,
}

// Slot pairing a `MoltSlot` quarantine gate, intrusive `next_idx` link, and inline payload.
struct NestSlot<T> {
    molt:     MoltSlot = MoltSlot { .. },
    next_idx: i32      = NEST_INVALID_IDX,
    value:    T        = default<T>(),
}

// Pool-wide O(1) freelist, lazy high-water mark, live count, and generation counter (24 B).
struct NestFreeState {
    free_head:  i32 = NEST_INVALID_IDX,
    live_count: i32 = 0,
    hw_mark:    i32 = 0,
    next_gen:   u64 = 1,
}

// Intrusive FIFO queue head/tail indices sharing `NestSlot<T>.next_idx` (8 B).
struct NestFifo {
    head: i32 = NEST_INVALID_IDX,
    tail: i32 = NEST_INVALID_IDX,
}

// Invariant(nest-arena-local): Caller-owned local container only; never place a `root struct`
// in globals because `thread_fn` forbids copying root structs across threads.
root struct NestArena<T> {
    free:     NestFreeState    = NestFreeState { .. },
    max_live: i32              = 0,
    items:    NestSlot<T>[>..] = [],
}

// Acquires a slot in O(1) from `fs.free_head` or by lazily bumping `fs.hw_mark < slots.len`.
// Assigns a pool-wide non-zero wrapping generation without requiring an initialization loop.
abortfree fn nest_acquire<T>(
    slots:    NestSlot<T>[:],
    fs:       NestFreeState&,
    init_val: T,
) -> NestHandle, bool {
    guard fs.live_count >= 0 && fs.live_count < NEST_MAX_SLOTS else {
        return NestHandle { .. }, false;
    }
    let use_free = fs.free_head >= 0;
    let idx = if use_free { fs.free_head as i64 } else { fs.hw_mark as i64 };
    guard idx >= 0 && idx < slots.len && idx < 0x7FFFFFFF else {
        return NestHandle { .. }, false;
    }
    let slot .= slots[idx];
    let next_free = slot.next_idx;
    let _, ok = molt_arm(slot.molt);
    guard ok else { return NestHandle { .. }, false; }
    let gen = if fs.next_gen == 0 { 1 } else { fs.next_gen };
    slot.molt.generation = gen;
    fs.next_gen = molt_next_gen(gen);
    if use_free {
        fs.free_head = next_free;
    } else {
        fs.hw_mark = (idx + 1) as! i32;
    }
    slot.next_idx = NEST_INVALID_IDX;
    slot.value = init_val;
    fs.live_count += 1;
    return NestHandle { slot_idx: idx, generation: gen }, true;
}

// Acquires a slot in O(1) from a grow-only `NestSlot<T>[>..]` arena paired with `NestFreeState`.
// Compatible with top-level `var g_*` arrays and local `NestArena<T>`; `max_live <= 0` is uncapped.
abortfree fn nest_arena_acquire<T>(
    items:    NestSlot<T>[>..]&,
    fs:       NestFreeState&,
    max_live: i32,
    init_val: T,
) -> NestHandle, bool {
    if max_live > 0 && fs.live_count >= max_live {
        return NestHandle { .. }, false;
    }
    guard fs.live_count >= 0 && fs.live_count < NEST_MAX_SLOTS && fs.hw_mark >= 0 else {
        return NestHandle { .. }, false;
    }
    if fs.free_head >= 0 || (fs.hw_mark as i64) < items.len {
        return nest_acquire(items[..], fs, init_val);
    }
    guard (fs.hw_mark as i64) == items.len else {
        return NestHandle { .. }, false;
    }
    let idx = items.len;
    guard idx >= 0 && idx < 0x7FFFFFFF else {
        return NestHandle { .. }, false;
    }
    let gen = if fs.next_gen == 0 { 1 } else { fs.next_gen };
    fs.next_gen = molt_next_gen(gen);
    items.push(NestSlot<T> {
        molt: MoltSlot {
            generation:   gen,
            inflight_ops: 0,
            ops_mask:     0,
            cancel_mask:  0,
            phase:        MoltPhase.Live,
        },
        next_idx: NEST_INVALID_IDX,
        value:    init_val,
    });
    fs.hw_mark = (idx + 1) as! i32;
    fs.live_count += 1;
    return NestHandle { slot_idx: idx, generation: gen }, true;
}

// Acquires a slot in O(1) from `fs.free_head` or by lazily bumping `fs.hw_mark < slots.len`,
// invoking `F(&slot.value)` in place without constructing or copying `T` on the stack.
abortfree fn nest_acquire_with<T, F>(
    slots: NestSlot<T>[:],
    fs:    NestFreeState&,
) -> NestHandle, bool {
    guard fs.live_count >= 0 && fs.live_count < NEST_MAX_SLOTS else {
        return NestHandle { .. }, false;
    }
    let use_free = fs.free_head >= 0;
    let idx = if use_free { fs.free_head as i64 } else { fs.hw_mark as i64 };
    guard idx >= 0 && idx < slots.len && idx < 0x7FFFFFFF else {
        return NestHandle { .. }, false;
    }
    let slot .= slots[idx];
    let next_free = slot.next_idx;
    let _, ok = molt_arm(slot.molt);
    guard ok else { return NestHandle { .. }, false; }
    let gen = if fs.next_gen == 0 { 1 } else { fs.next_gen };
    slot.molt.generation = gen;
    fs.next_gen = molt_next_gen(gen);
    if use_free {
        fs.free_head = next_free;
    } else {
        fs.hw_mark = (idx + 1) as! i32;
    }
    slot.next_idx = NEST_INVALID_IDX;
    F(&slot.value);
    fs.live_count += 1;
    return NestHandle { slot_idx: idx, generation: gen }, true;
}

// Acquires a slot in O(1) from a grow-only `NestSlot<T>[>..]` arena paired with `NestFreeState`,
// invoking `F(&slot.value)` in place so large slab payloads avoid stack construction and copies.
abortfree fn nest_arena_acquire_with<T, F>(
    items:    NestSlot<T>[>..]&,
    fs:       NestFreeState&,
    max_live: i32,
) -> NestHandle, bool {
    if max_live > 0 && fs.live_count >= max_live {
        return NestHandle { .. }, false;
    }
    guard fs.live_count >= 0 && fs.live_count < NEST_MAX_SLOTS && fs.hw_mark >= 0 else {
        return NestHandle { .. }, false;
    }
    if fs.free_head >= 0 || (fs.hw_mark as i64) < items.len {
        return nest_acquire_with(items[..], fs) { v => F(v); };
    }
    guard (fs.hw_mark as i64) == items.len else {
        return NestHandle { .. }, false;
    }
    let idx = items.len;
    guard idx >= 0 && idx < 0x7FFFFFFF else {
        return NestHandle { .. }, false;
    }
    let gen = if fs.next_gen == 0 { 1 } else { fs.next_gen };
    fs.next_gen = molt_next_gen(gen);
    items.push(NestSlot<T> {
        molt: MoltSlot {
            generation:   gen,
            inflight_ops: 0,
            ops_mask:     0,
            cancel_mask:  0,
            phase:        MoltPhase.Live,
        },
        next_idx: NEST_INVALID_IDX,
        value:    default<T>(),
    });
    fs.hw_mark = (idx + 1) as! i32;
    fs.live_count += 1;
    if idx < items.len {
        F(&items[idx].value);
    }
    return NestHandle { slot_idx: idx, generation: gen }, true;
}

// Returns `h.slot_idx` when `h` matches a Live slot's generation; returns -1 otherwise.
abortfree fn nest_lookup<T>(slots: const NestSlot<T>[:], h: NestHandle) -> i64 {
    let idx = h.slot_idx;
    guard h.generation != 0 && idx >= 0 && idx < slots.len else { return -1; }
    let m = slots[idx].molt;
    guard m.phase == MoltPhase.Live && m.generation == h.generation else { return -1; }
    return idx;
}

// Admits one counted in-flight operation on a Live slot matching `h`.
abortfree fn nest_begin_op<T>(slots: NestSlot<T>[:], h: NestHandle) -> bool {
    let idx = nest_lookup(slots, h);
    guard idx >= 0 && idx < slots.len else { return false; }
    return molt_begin_op(slots[idx].molt);
}

// Idempotently marks `bit` armed on a Live slot matching `h`.
abortfree fn nest_begin_op_bit<T>(slots: NestSlot<T>[:], h: NestHandle, bit: u8) -> bool {
    let idx = nest_lookup(slots, h);
    guard idx >= 0 && idx < slots.len else { return false; }
    return molt_begin_op_bit(slots[idx].molt, bit);
}

// Begins draining a Live slot matching `h`; rejects stale, Free, Draining, or Ready handles.
abortfree fn nest_begin_drain<T>(slots: NestSlot<T>[:], h: NestHandle) -> bool {
    let idx = nest_lookup(slots, h);
    guard idx >= 0 && idx < slots.len else { return false; }
    return molt_begin_drain(slots[idx].molt);
}

// Finishes one counted in-flight operation on a Live or Draining slot matching `h`.
abortfree fn nest_finish_op<T>(slots: NestSlot<T>[:], h: NestHandle) -> bool {
    let idx = h.slot_idx;
    guard h.generation != 0 && idx >= 0 && idx < slots.len else { return false; }
    let slot .= slots[idx];
    guard slot.molt.generation == h.generation &&
          (slot.molt.phase == MoltPhase.Live || slot.molt.phase == MoltPhase.Draining) else {
        return false;
    }
    return molt_finish_op(slot.molt);
}

// Idempotently clears `bit` on a Live or Draining slot matching `h`.
abortfree fn nest_finish_op_bit<T>(slots: NestSlot<T>[:], h: NestHandle, bit: u8) -> bool {
    let idx = h.slot_idx;
    guard h.generation != 0 && idx >= 0 && idx < slots.len else { return false; }
    let slot .= slots[idx];
    guard slot.molt.generation == h.generation &&
          (slot.molt.phase == MoltPhase.Live || slot.molt.phase == MoltPhase.Draining) else {
        return false;
    }
    return molt_finish_op_bit(slot.molt, bit);
}

// Defense(nest-fifo-freelist-alias): Reclaims a Ready slot matching `h`, invokes `F(&slot.value)`
// so callers can zeroize secrets without importing `core.crypto.ct`, and pushes `h.slot_idx` onto
// `fs.free_head` in O(1). Rejects any node still linked in a FIFO (`next_idx != -1`, incl. tail).
abortfree fn nest_reclaim_with<T, F>(
    slots: NestSlot<T>[:],
    fs:    NestFreeState&,
    h:     NestHandle,
) -> bool {
    let idx = h.slot_idx;
    guard h.generation != 0 && idx >= 0 && idx < slots.len && idx < 0x7FFFFFFF else {
        return false;
    }
    let slot .= slots[idx];
    guard slot.molt.generation == h.generation && slot.next_idx == NEST_INVALID_IDX else {
        return false;
    }
    guard molt_reclaim(slot.molt) else { return false; }
    F(&slot.value);
    slot.next_idx = fs.free_head;
    fs.free_head = idx as! i32;
    if fs.live_count > 0 {
        fs.live_count -= 1;
    }
    return true;
}

// Reclaims a Ready slot matching `h`, resets its payload to `default<T>()`, and pushes
// `h.slot_idx` onto `fs.free_head` in O(1). Rejects any queued FIFO node (`next_idx != -1`).
abortfree fn nest_reclaim<T>(slots: NestSlot<T>[:], fs: NestFreeState&, h: NestHandle) -> bool {
    let idx = h.slot_idx;
    guard h.generation != 0 && idx >= 0 && idx < slots.len && idx < 0x7FFFFFFF else {
        return false;
    }
    let slot .= slots[idx];
    guard slot.molt.generation == h.generation && slot.next_idx == NEST_INVALID_IDX else {
        return false;
    }
    guard molt_reclaim(slot.molt) else { return false; }
    slot.value = default<T>();
    slot.next_idx = fs.free_head;
    fs.free_head = idx as! i32;
    if fs.live_count > 0 {
        fs.live_count -= 1;
    }
    return true;
}

// Defense(nest-release-one-step): One-step Live -> Free drain+reclaim for non-quarantined pools.
// Validates generation, Live phase, zero `inflight_ops`/`ops_mask`, and detached `next_idx == -1`
// before mutating slot phase so failures remain transactional, then invokes `F(&slot.value)`.
abortfree fn nest_release_with<T, F>(
    slots: NestSlot<T>[:],
    fs:    NestFreeState&,
    h:     NestHandle,
) -> bool {
    let idx = h.slot_idx;
    guard h.generation != 0 && idx >= 0 && idx < slots.len && idx < (NEST_MAX_SLOTS as i64) else {
        return false;
    }
    let slot .= slots[idx];
    guard slot.molt.generation == h.generation &&
          slot.molt.phase == MoltPhase.Live &&
          slot.molt.inflight_ops == 0 &&
          slot.molt.ops_mask == 0 &&
          slot.next_idx == NEST_INVALID_IDX else {
        return false;
    }
    guard molt_begin_drain(slot.molt) && molt_reclaim(slot.molt) else { return false; }
    F(&slot.value);
    slot.next_idx = fs.free_head;
    fs.free_head = idx as! i32;
    if fs.live_count > 0 {
        fs.live_count -= 1;
    }
    return true;
}

// One-step Live -> Free drain+reclaim for non-quarantined pools, resetting payload to `default<T>()`.
// Rejects stale, non-Live, active-op (`inflight_ops != 0` or `ops_mask != 0`), or queued slots.
abortfree fn nest_release<T>(slots: NestSlot<T>[:], fs: NestFreeState&, h: NestHandle) -> bool {
    let idx = h.slot_idx;
    guard h.generation != 0 && idx >= 0 && idx < slots.len && idx < (NEST_MAX_SLOTS as i64) else {
        return false;
    }
    let slot .= slots[idx];
    guard slot.molt.generation == h.generation &&
          slot.molt.phase == MoltPhase.Live &&
          slot.molt.inflight_ops == 0 &&
          slot.molt.ops_mask == 0 &&
          slot.next_idx == NEST_INVALID_IDX else {
        return false;
    }
    guard molt_begin_drain(slot.molt) && molt_reclaim(slot.molt) else { return false; }
    slot.value = default<T>();
    slot.next_idx = fs.free_head;
    fs.free_head = idx as! i32;
    if fs.live_count > 0 {
        fs.live_count -= 1;
    }
    return true;
}

// Defense(nest-trim-aba): Drops trailing Free slots from a grow-only `NestSlot<T>[>..]` arena
// down to `min_keep` while preserving `fs.next_gen` so stale handles remain invalid after resize
// or clear. Stops at any Live, Draining, or Ready slot and rebuilds `fs.free_head` over
// `0..new_len`. Returns the number of trailing slots reclaimed (0 if tail is non-Free or <= min_keep).
abortfree fn nest_arena_trim<T>(
    items:    NestSlot<T>[>..]&,
    fs:       NestFreeState&,
    min_keep: i64 = 0,
) -> i64 {
    let old_len = items.len;
    let keep_floor = max(0, min(min_keep, old_len));
    guard old_len > keep_floor && old_len <= (NEST_MAX_SLOTS as i64) else { return 0; }
    var high = old_len;
    while high > keep_floor && high > 0 && high <= items.len && items[high - 1].molt.phase == MoltPhase.Free {
        high -= 1;
    }
    guard high < old_len else { return 0; }
    if high == 0 {
        items.clear();
        fs.free_head = NEST_INVALID_IDX;
        fs.hw_mark = 0;
        return old_len;
    }
    items.resize(high);
    fs.hw_mark = high as! i32;
    fs.free_head = NEST_INVALID_IDX;
    for i in high {
        guard i >= 0 && i < items.len else { break; }
        if items[i].molt.phase == MoltPhase.Free {
            items[i].next_idx = fs.free_head;
            fs.free_head = i as! i32;
        }
    }
    return old_len - high;
}

// Appends a Live slot referenced by `h` to `fifo` using `next_idx` in O(1).
// Marks the tail with `NEST_FIFO_TAIL` (`-2`) so reclaim rejects queued tails and sole elements.
abortfree fn nest_fifo_push<T>(slots: NestSlot<T>[:], fifo: NestFifo&, h: NestHandle) -> bool {
    let idx = nest_lookup(slots, h);
    guard idx >= 0 && idx < slots.len && idx < 0x7FFFFFFF else { return false; }
    let idx32 = idx as! i32;
    guard slots[idx].next_idx == NEST_INVALID_IDX && fifo.tail != idx32 else {
        return false;
    }
    let t = fifo.tail as i64;
    if t >= 0 {
        guard fifo.head >= 0 && t < slots.len &&
              slots[t].molt.phase != MoltPhase.Free &&
              slots[t].next_idx == NEST_FIFO_TAIL else {
            return false;
        }
        slots[t].next_idx = idx32;
    } else {
        guard fifo.tail == NEST_INVALID_IDX else { return false; }
        fifo.head = idx32;
    }
    slots[idx].next_idx = NEST_FIFO_TAIL;
    fifo.tail = idx32;
    return true;
}

// Pops the head node from `fifo` in O(1), clears its `next_idx`, and returns its handle.
// Fails closed if the head slot is Free or not tagged as a FIFO node (`-2` or `>= 0`).
abortfree fn nest_fifo_pop<T>(slots: NestSlot<T>[:], fifo: NestFifo&) -> NestHandle, bool {
    let head = fifo.head as i64;
    guard head >= 0 && head < slots.len else {
        fifo.head = NEST_INVALID_IDX;
        fifo.tail = NEST_INVALID_IDX;
        return NestHandle { .. }, false;
    }
    let slot .= slots[head];
    let nxt = slot.next_idx;
    let gen = slot.molt.generation;
    guard gen != 0 && slot.molt.phase != MoltPhase.Free &&
          (nxt == NEST_FIFO_TAIL || nxt >= 0) else {
        fifo.head = NEST_INVALID_IDX;
        fifo.tail = NEST_INVALID_IDX;
        return NestHandle { .. }, false;
    }
    slot.next_idx = NEST_INVALID_IDX;
    if nxt >= 0 && (nxt as i64) < slots.len {
        fifo.head = nxt;
    } else {
        fifo.head = NEST_INVALID_IDX;
        fifo.tail = NEST_INVALID_IDX;
    }
    return NestHandle { slot_idx: head, generation: gen }, true;
}

// Defense(nest-fifo-unlink-tail): Preserves `NEST_FIFO_TAIL` (`-2`) on any promoted tail so
// `nest_reclaim` keeps rejecting queued tail and sole-node slots after an unlink.
abortfree inline fn nest_fifo_detach<T>(
    slots: NestSlot<T>[:],
    fifo:  NestFifo&,
    prev:  i64,
    cur:   i64,
    nxt:   i32,
) {
    if prev >= 0 && prev < slots.len {
        slots[prev].next_idx = if nxt >= 0 { nxt } else { NEST_FIFO_TAIL };
    } else {
        fifo.head = if nxt >= 0 { nxt } else { NEST_INVALID_IDX };
    }
    if fifo.tail == (cur as! i32) {
        fifo.tail = if prev >= 0 { prev as! i32 } else { NEST_INVALID_IDX };
    }
    if cur >= 0 && cur < slots.len {
        slots[cur].next_idx = NEST_INVALID_IDX;
    }
}

// Unlinks the first Live node in `fifo` for which `F(&slot.value)` returns true, preserving
// `NEST_FIFO_TAIL` (`-2`) on any promoted tail. Fails closed on corrupt links or cycles.
abortfree fn nest_fifo_unlink_if<T, F>(slots: NestSlot<T>[:], fifo: NestFifo&) -> NestHandle, bool {
    let n_slots = slots.len;
    var prev:  i64 = -1;
    var cur:   i64 = fifo.head as i64;
    var steps: i64 = 0;
    while cur >= 0 && cur < n_slots && steps < n_slots {
        let slot .= slots[cur];
        let nxt = slot.next_idx;
        let gen = slot.molt.generation;
        let valid_next = nxt == NEST_FIFO_TAIL || (nxt >= 0 && (nxt as i64) < slots.len);
        guard gen != 0 && slot.molt.phase != MoltPhase.Free && valid_next &&
              (nxt == NEST_FIFO_TAIL) == (fifo.tail == (cur as! i32)) else {
            return NestHandle { .. }, false;
        }
        if slot.molt.phase == MoltPhase.Live && F(&slot.value) {
            nest_fifo_detach(slots, fifo, prev, cur, nxt);
            return NestHandle { slot_idx: cur, generation: gen }, true;
        }
        prev = cur;
        cur = nxt as i64;
        steps += 1;
    }
    return NestHandle { .. }, false;
}

// Unlinks the specific queued node matching `h` (Live, Draining, or Ready) from `fifo`,
// preserving `NEST_FIFO_TAIL` (`-2`) on any promoted tail. Fails closed if `h` is stale,
// detached, not in `fifo`, or if links are corrupt.
abortfree fn nest_fifo_unlink<T>(slots: NestSlot<T>[:], fifo: NestFifo&, h: NestHandle) -> bool {
    let target = h.slot_idx;
    guard h.generation != 0 && target >= 0 && target < slots.len &&
          target < (NEST_MAX_SLOTS as i64) else {
        return false;
    }
    let t_next = slots[target].next_idx;
    guard slots[target].molt.generation == h.generation &&
          slots[target].molt.phase != MoltPhase.Free &&
          (t_next == NEST_FIFO_TAIL || t_next >= 0) else {
        return false;
    }
    let n_slots = slots.len;
    var prev:  i64 = -1;
    var cur:   i64 = fifo.head as i64;
    var steps: i64 = 0;
    while cur >= 0 && cur < n_slots && steps < n_slots {
        let slot .= slots[cur];
        let nxt = slot.next_idx;
        let gen = slot.molt.generation;
        let valid_next = nxt == NEST_FIFO_TAIL || (nxt >= 0 && (nxt as i64) < slots.len);
        guard gen != 0 && slot.molt.phase != MoltPhase.Free && valid_next &&
              (nxt == NEST_FIFO_TAIL) == (fifo.tail == (cur as! i32)) else {
            return false;
        }
        if cur == target {
            nest_fifo_detach(slots, fifo, prev, cur, nxt);
            return true;
        }
        prev = cur;
        cur = nxt as i64;
        steps += 1;
    }
    return false;
}

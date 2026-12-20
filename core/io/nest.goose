// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// ============================================================================
// Nest O(1) Intrusive Generational Pool (core/io/nest.goose)
// ----------------------------------------------------------------------------
//   NestSlot<T>[:] + NestFreeState (lazy hw_mark / O(1) free_head stack)
//     -> nest_acquire / nest_arena_acquire -> NestHandle(slot_idx, generation)
//     -> nest_lookup / nest_begin_op{,_bit} / nest_begin_drain
//     -> nest_finish_op{,_bit} -> nest_reclaim{,_with<T, F>} -> free_head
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
checkfree fn nest_acquire<T>(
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
checkfree fn nest_arena_acquire<T>(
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

// Returns `h.slot_idx` when `h` matches a Live slot's generation; returns -1 otherwise.
checkfree fn nest_lookup<T>(slots: const NestSlot<T>[:], h: NestHandle) -> i64 {
    let idx = h.slot_idx;
    guard h.generation != 0 && idx >= 0 && idx < slots.len else { return -1; }
    let m = slots[idx].molt;
    guard m.phase == MoltPhase.Live && m.generation == h.generation else { return -1; }
    return idx;
}

// Admits one counted in-flight operation on a Live slot matching `h`.
checkfree fn nest_begin_op<T>(slots: NestSlot<T>[:], h: NestHandle) -> bool {
    let idx = nest_lookup(slots, h);
    guard idx >= 0 && idx < slots.len else { return false; }
    return molt_begin_op(slots[idx].molt);
}

// Idempotently marks `bit` armed on a Live slot matching `h`.
checkfree fn nest_begin_op_bit<T>(slots: NestSlot<T>[:], h: NestHandle, bit: u8) -> bool {
    let idx = nest_lookup(slots, h);
    guard idx >= 0 && idx < slots.len else { return false; }
    return molt_begin_op_bit(slots[idx].molt, bit);
}

// Begins draining a Live slot matching `h`; rejects stale, Free, Draining, or Ready handles.
checkfree fn nest_begin_drain<T>(slots: NestSlot<T>[:], h: NestHandle) -> bool {
    let idx = nest_lookup(slots, h);
    guard idx >= 0 && idx < slots.len else { return false; }
    return molt_begin_drain(slots[idx].molt);
}

// Finishes one counted in-flight operation on a Live or Draining slot matching `h`.
checkfree fn nest_finish_op<T>(slots: NestSlot<T>[:], h: NestHandle) -> bool {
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
checkfree fn nest_finish_op_bit<T>(slots: NestSlot<T>[:], h: NestHandle, bit: u8) -> bool {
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
checkfree fn nest_reclaim_with<T, F>(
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
checkfree fn nest_reclaim<T>(slots: NestSlot<T>[:], fs: NestFreeState&, h: NestHandle) -> bool {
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

// Appends a Live slot referenced by `h` to `fifo` using `next_idx` in O(1).
// Marks the tail with `NEST_FIFO_TAIL` (`-2`) so reclaim rejects queued tails and sole elements.
checkfree fn nest_fifo_push<T>(slots: NestSlot<T>[:], fifo: NestFifo&, h: NestHandle) -> bool {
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
checkfree fn nest_fifo_pop<T>(slots: NestSlot<T>[:], fifo: NestFifo&) -> NestHandle, bool {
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

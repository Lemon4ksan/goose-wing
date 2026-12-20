// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === Wing Spar Nest Pool (spar/nest.goose) ===
//
// Module map:
//   caller-owned NestSlot<T>[N] -> nest_acquire -> NestHandle(slot_idx, generation)
//     -> nest_lookup / nest_begin_op / nest_begin_drain / nest_finish_op / nest_reclaim
//
// Invariant(ABA Safety):
//   * Every operation verifies `h.generation != 0`, bounds on `h.slot_idx`, and exact
//     `slot.molt.generation == h.generation` before touching slot state.
//   * Stale handles from a previous occupant are rejected across lookup, op admission,
//     drain, op completion, and reclaim.
//
// Non-goals: dynamic growth ([>..]), global freelists, locking.
namespace wing_spar;

import std;
import .molt;

// Generational handle referencing one slot inside a caller-owned `NestSlot<T>` slice.
struct NestHandle {
    slot_idx:   i64 = -1,
    generation: u64 = 0,
}

// Fixed-layout slot pairing a `MoltSlot` quarantine gate with an inline payload value.
struct NestSlot<T> {
    molt:  MoltSlot = MoltSlot { .. },
    value: T        = default<T>(),
}

// Acquires the first Free slot, arms a fresh non-zero generation, and stores `init_val`.
checkfree fn nest_acquire<T>(slots: NestSlot<T>[:], init_val: T) -> NestHandle, bool {
    for i in slots.len {
        let slot .= slots[i];
        if slot.molt.phase == MoltPhase.Free {
            let gen, ok = molt_arm(slot.molt);
            guard ok else { return NestHandle { .. }, false; }
            slot.value = init_val;
            return NestHandle { slot_idx: i, generation: gen }, true;
        }
    }
    return NestHandle { .. }, false;
}

// Returns `h.slot_idx` when `h` matches a Live slot's generation; returns -1 otherwise.
checkfree fn nest_lookup<T>(slots: const NestSlot<T>[:], h: NestHandle) -> i64 {
    let idx = h.slot_idx;
    guard h.generation != 0 && idx >= 0 && idx < slots.len else { return -1; }
    let m = slots[idx].molt;
    guard m.phase == MoltPhase.Live && m.generation == h.generation else { return -1; }
    return idx;
}

// Admits one in-flight operation on a Live slot matching `h`.
checkfree fn nest_begin_op<T>(slots: NestSlot<T>[:], h: NestHandle) -> bool {
    let idx = nest_lookup(slots, h);
    guard idx >= 0 && idx < slots.len else { return false; }
    return molt_begin_op(slots[idx].molt);
}

// Begins draining a Live slot matching `h`; rejects stale, Free, Draining, or Ready handles.
checkfree fn nest_begin_drain<T>(slots: NestSlot<T>[:], h: NestHandle) -> bool {
    let idx = nest_lookup(slots, h);
    guard idx >= 0 && idx < slots.len else { return false; }
    return molt_begin_drain(slots[idx].molt);
}

// Finishes one in-flight operation on a Live or Draining slot matching `h`.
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

// Reclaims a Ready slot matching `h` and resets its payload to `default<T>()`.
checkfree fn nest_reclaim<T>(slots: NestSlot<T>[:], h: NestHandle) -> bool {
    let idx = h.slot_idx;
    guard h.generation != 0 && idx >= 0 && idx < slots.len else { return false; }
    let slot .= slots[idx];
    guard slot.molt.generation == h.generation else { return false; }
    guard molt_reclaim(slot.molt) else { return false; }
    slot.value = default<T>();
    return true;
}

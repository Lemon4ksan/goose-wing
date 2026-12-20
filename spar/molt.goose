// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === Wing Spar Molt Lifecycle (spar/molt.goose) ===
//
// Module map:
//   Free --(molt_arm, gen += 1)--> Live --(molt_begin_drain, ops > 0)--> Draining
//    ^                              |                                       |
//    |                    (drain, ops == 0)                       (last molt_finish_op)
//    |                              v                                       v
//    `------(molt_reclaim)------- Ready <-----------------------------------'
//
// Invariant(Molt Quarantine):
//   * `generation` is non-zero in Live, Draining, and Ready; wraps 0xFFFFFFFFFFFFFFFF -> 1.
//   * New operations are accepted only in Live; draining slots reject admission immediately.
//   * Reclaim succeeds only in Ready with `inflight_ops == 0`, preserving `generation` so the
//     next acquire strictly advances it and invalidates stale handles.
//
// Non-goals: slot storage, locks, destructors, global counters.
namespace wing_spar;

import std;

const MOLT_MAX_INFLIGHT: u32 = 0xFFFFFFFF;

// Quarantine and generation-drain lifecycle states for a reusable slot.
enum MoltPhase {
    Free,
    Live,
    Draining,
    Ready,
}

// Per-slot generation and in-flight operation gate (16 B, zero globals, zero [>..]).
struct MoltSlot {
    generation:   u64       = 0,
    inflight_ops: u32       = 0,
    phase:        MoltPhase = MoltPhase.Free,
}

// Computes the next non-zero wrapping generation ID (0 is reserved as invalid).
checkfree inline fn molt_next_gen(cur: u64) -> u64 {
    let next = cur + 1;
    return if next == 0 { 1 } else { next };
}

// Transitions Free -> Live with a new non-zero generation; fails if slot is not Free.
checkfree fn molt_arm(m: MoltSlot&) -> u64, bool {
    guard m.phase == MoltPhase.Free && m.inflight_ops == 0 else { return 0, false; }
    m.generation = molt_next_gen(m.generation);
    m.phase = MoltPhase.Live;
    return m.generation, true;
}

// Admits one in-flight operation while Live; fails in Free, Draining, Ready, or at counter max.
checkfree fn molt_begin_op(m: MoltSlot&) -> bool {
    guard m.phase == MoltPhase.Live && m.inflight_ops < MOLT_MAX_INFLIGHT else { return false; }
    m.inflight_ops += 1;
    return true;
}

// Moves Live -> Ready (when inflight_ops == 0) or Live -> Draining (otherwise).
// Returns false without mutating state when already Free, Draining, or Ready.
checkfree fn molt_begin_drain(m: MoltSlot&) -> bool {
    guard m.phase == MoltPhase.Live else { return false; }
    m.phase = if m.inflight_ops == 0 { MoltPhase.Ready } else { MoltPhase.Draining };
    return true;
}

// Completes one in-flight operation and promotes Draining -> Ready when the last op finishes.
// Fails without underflowing when `inflight_ops == 0`.
checkfree fn molt_finish_op(m: MoltSlot&) -> bool {
    guard m.inflight_ops > 0 else { return false; }
    m.inflight_ops -= 1;
    if m.phase == MoltPhase.Draining && m.inflight_ops == 0 {
        m.phase = MoltPhase.Ready;
    }
    return true;
}

// Defense(Use-After-Drain): true only after quarantine drains every in-flight operation.
checkfree inline fn molt_can_reclaim(m: const MoltSlot&) -> bool {
    return m.phase == MoltPhase.Ready && m.inflight_ops == 0;
}

// Transitions Ready -> Free while retaining `generation` for ABA-safe next arming.
checkfree fn molt_reclaim(m: MoltSlot&) -> bool {
    guard molt_can_reclaim(m) else { return false; }
    m.phase = MoltPhase.Free;
    return true;
}

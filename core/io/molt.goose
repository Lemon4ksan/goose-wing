// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// ============================================================================
// Molt Quarantine & In-Flight Operation Gate (core/io/molt.goose)
// ----------------------------------------------------------------------------
//   Free --(molt_arm)--> Live --(molt_begin_drain, pending > 0)--> Draining
//    ^                    |                                           |
//    |          (drain, pending == 0)                   (last finish_op / bit)
//    |                    v                                           v
//    `--(molt_reclaim)-- Ready <--------------------------------------'
//         (gen = next)
//
// Invariant(molt-quarantine):
//   * `generation` stays non-zero across all states (wraps U64_MAX -> 1, U16_MAX -> 1)
//     and advances on reclaim so stale handles and late CQEs fail even while Free.
//   * New ops and op bits are accepted only while Live; Draining rejects admission
//     immediately and waits until both `inflight_ops == 0` and `ops_mask == 0`.
//   * `ops_mask` packs mutually exclusive backend flags (RIO rx_inflight / io_uring
//     rx_armed share bit 0) plus NOTIF, PBUF, ACCEPT, POLL, CONNECT, and TLS into 1 byte.
//
// Usage:
//   var m = core::MoltSlot { .. };
//   let gen, ok = core::molt_arm(m);
//   let _ = core::molt_begin_op(m); let _ = core::molt_begin_drain(m);
//   let _ = core::molt_finish_op(m); let _ = core::molt_reclaim(m);
//
// Non-goals: slot storage, locks, destructors, global counters, crypto imports.
// ============================================================================
namespace wing_core;

import std;

const MOLT_MAX_INFLIGHT: u32 = 0xFFFFFFFF;

const MOLT_OP_RX:      u8 = 1 << 0; // rx_inflight (RIO) / rx_armed (io_uring)
const MOLT_OP_TX:      u8 = 1 << 1; // tx_inflight (RIO clears at rio_tx_inflight == 0)
const MOLT_OP_NOTIF:   u8 = 1 << 2; // tx_notif_pending (F_MORE until F_NOTIF)
const MOLT_OP_PBUF:    u8 = 1 << 3; // io_uring provided-buffer lease pending recycle
const MOLT_OP_ACCEPT:  u8 = 1 << 4; // accept_armed
const MOLT_OP_POLL:    u8 = 1 << 5; // poll_w_armed / kTLS POLL_ADD
const MOLT_OP_CONNECT: u8 = 1 << 6; // connect_armed
const MOLT_OP_TLS:     u8 = 1 << 7; // in-flight kTLS or handshake pin

// Matches net/accel.goose reactor_slot_inflight_any (RX, TX, and zerocopy NOTIF).
const MOLT_REACTOR_DRAIN_MASK: u8 = MOLT_OP_RX | MOLT_OP_TX | MOLT_OP_NOTIF;

// Matches net/io_host_internal.goose host-quarantine-flags (7 flags across 6 bits).
const MOLT_HOST_DRAIN_MASK: u8 =
    MOLT_OP_RX | MOLT_OP_TX | MOLT_OP_NOTIF | MOLT_OP_ACCEPT | MOLT_OP_POLL | MOLT_OP_CONNECT;

// Quarantine and generation-drain lifecycle states for a reusable slot.
// Defaults to `Free`. Transitions follow `Free -> Live -> (Draining ->) Ready -> Free`.
// Distinct from `ConnectStatus` or socket readiness: tracks slot reuse safety only.
enum MoltPhase {
    // Slot is idle and unowned. `molt_arm` transitions it to `Live`; op admission and drain reject.
    Free,
    // Slot is actively owned. Accepts new counted ops (`molt_begin_op`) and bit flags
    // (`molt_begin_op_bit`), and `molt_begin_drain` may start teardown.
    Live,
    // Teardown requested while at least one op or drain-mask bit remained pending. Rejects new
    // ops until the last `molt_finish_op` / `molt_finish_op_bit` promotes the slot to `Ready`.
    Draining,
    // Drain finished with zero pending ops and bits. Eligible for `molt_reclaim`, which bumps
    // `generation` (wrapping to 1, never 0) and returns the slot to `Free`.
    Ready,
}

// Per-slot generation, counter, and bitmask quarantine gate (16 B, zero globals, zero [>..]).
struct MoltSlot {
    generation:   u64       = 1,
    inflight_ops: u32       = 0,
    ops_mask:     u8        = 0,
    cancel_mask:  u8        = 0,
    phase:        MoltPhase = MoltPhase.Free,
}

// Returns the next non-zero wrapping 64-bit generation ID (0 is reserved as invalid).
checkfree inline fn molt_next_gen(cur: u64) -> u64 {
    let next = cur + 1;
    return if next == 0 { 1 } else { next };
}

// Invariant(molt-non-zero-gen-u16): Wraps 65535 -> 1 so 0 never identifies a live slot
// or late kernel completion across SoA link tables and parked wake tokens.
checkfree inline fn molt_next_gen_u16(cur: u16) -> u16 {
    let next = cur + 1;
    return if next == 0 { 1 } else { next };
}

// Reports whether any bit in `bit` is currently armed in `mask`.
checkfree inline fn molt_has_op(mask: u8, bit: u8) -> bool {
    return (mask & bit) != 0;
}

// Marks `bit` armed in a raw SoA `ops_mask`.
checkfree inline fn molt_set_op(mask: u8&, bit: u8) {
    mask |= bit;
}

// Clears `bit` from both `ops_mask` and `cancel_mask` on completion or cancel drain.
checkfree inline fn molt_clear_op(mask: u8&, cancel: u8&, bit: u8) {
    mask &= ~bit;
    cancel &= ~bit;
}

// Reports whether any operation bit covered by `drain_mask` remains pending.
checkfree inline fn molt_mask_pending(ops_mask: u8, drain_mask: u8) -> bool {
    return (ops_mask & drain_mask) != 0;
}

// Transitions a raw SoA `phase` from Live to Ready (no pending drain bits) or Draining.
// Use `molt_begin_drain` instead when managing a full `MoltSlot` with `inflight_ops`.
checkfree inline fn molt_begin_drain_mask(phase: MoltPhase&, ops_mask: u8, drain_mask: u8) -> bool {
    guard phase == MoltPhase.Live else { return false; }
    phase = if molt_mask_pending(ops_mask, drain_mask) {
        MoltPhase.Draining
    } else {
        MoltPhase.Ready
    };
    return true;
}

// Defense(molt-mask-reclaim): True only when phase is Ready and every drain bit is clear.
checkfree inline fn molt_can_reclaim_mask(phase: MoltPhase, ops_mask: u8, drain_mask: u8) -> bool {
    return phase == MoltPhase.Ready && !molt_mask_pending(ops_mask, drain_mask);
}

// Transitions Free -> Live preserving the non-zero generation already bumped on reclaim.
// Promotes an explicitly zeroed generation to 1 so callers never observe generation 0.
checkfree fn molt_arm(m: MoltSlot&) -> u64, bool {
    guard m.phase == MoltPhase.Free && m.inflight_ops == 0 && m.ops_mask == 0 else {
        return 0, false;
    }
    if m.generation == 0 {
        m.generation = 1;
    }
    m.cancel_mask = 0;
    m.phase = MoltPhase.Live;
    return m.generation, true;
}

// Admits one counted in-flight operation while Live; rejects Free, Draining, Ready, or max.
checkfree fn molt_begin_op(m: MoltSlot&) -> bool {
    guard m.phase == MoltPhase.Live && m.inflight_ops < MOLT_MAX_INFLIGHT else { return false; }
    m.inflight_ops += 1;
    return true;
}

// Idempotently marks `bit` armed while Live; rejects bit 0 and non-Live phases.
checkfree fn molt_begin_op_bit(m: MoltSlot&, bit: u8) -> bool {
    guard bit != 0 && m.phase == MoltPhase.Live else { return false; }
    molt_set_op(m.ops_mask, bit);
    return true;
}

// Records a one-shot cancel request for armed `bit` to avoid duplicate cancel SQEs.
checkfree fn molt_cancel_op_bit(m: MoltSlot&, bit: u8) -> bool {
    guard bit != 0 && (m.ops_mask & bit) != 0 && (m.cancel_mask & bit) == 0 else {
        return false;
    }
    m.cancel_mask |= bit;
    return true;
}

// Moves Live -> Ready when both `inflight_ops` and `ops_mask` are 0, else Live -> Draining.
checkfree fn molt_begin_drain(m: MoltSlot&) -> bool {
    guard m.phase == MoltPhase.Live else { return false; }
    m.phase = if m.inflight_ops == 0 && m.ops_mask == 0 {
        MoltPhase.Ready
    } else {
        MoltPhase.Draining
    };
    return true;
}

// Completes one counted operation; promotes Draining -> Ready when counter and mask hit 0.
checkfree fn molt_finish_op(m: MoltSlot&) -> bool {
    guard m.inflight_ops > 0 else { return false; }
    m.inflight_ops -= 1;
    if m.phase == MoltPhase.Draining && m.inflight_ops == 0 && m.ops_mask == 0 {
        m.phase = MoltPhase.Ready;
    }
    return true;
}

// Idempotently clears `bit` from `ops_mask`/`cancel_mask` while Live or Draining and promotes
// Draining -> Ready when no counted ops or mask bits remain.
checkfree fn molt_finish_op_bit(m: MoltSlot&, bit: u8) -> bool {
    guard bit != 0 && (m.phase == MoltPhase.Live || m.phase == MoltPhase.Draining) else {
        return false;
    }
    molt_clear_op(m.ops_mask, m.cancel_mask, bit);
    if m.phase == MoltPhase.Draining && m.inflight_ops == 0 && m.ops_mask == 0 {
        m.phase = MoltPhase.Ready;
    }
    return true;
}

// Defense(molt-use-after-drain): True only after quarantine drains every op and bit flag.
checkfree inline fn molt_can_reclaim(m: const MoltSlot&) -> bool {
    return m.phase == MoltPhase.Ready && m.inflight_ops == 0 && m.ops_mask == 0;
}

// Transitions Ready -> Free and bumps `generation` so stale handles fail even while Free.
checkfree fn molt_reclaim(m: MoltSlot&) -> bool {
    guard molt_can_reclaim(m) else { return false; }
    m.cancel_mask = 0;
    m.generation = molt_next_gen(m.generation);
    m.phase = MoltPhase.Free;
    return true;
}

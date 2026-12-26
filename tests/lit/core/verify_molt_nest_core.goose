// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Verification of core/io/molt.goose and core/io/nest.goose via wing_spar (zero globals,
// zero goose-crypto).
// RUN: goose build -O2 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s
// CHECK: MOLT_MASK_DRAIN_OK
// CHECK: MOLT_GEN_WRAP_OK
// CHECK: NEST_FREELIST_AND_HW_OK
// CHECK: NEST_FIFO_OK
// CHECK: NEST_ZEROIZE_HOOK_OK
// CHECK: NEST_ABA_REJECT_OK
// CHECK: NEST_ARENA_LOCAL_OK
// CHECK: MOLT_NEST_CORE_ALL_OK

import std;
import wing_spar from "../../..";
import goose_core from "Lemon4ksan/goose-core@v0.1.0";

namespace core = wing_core;

struct SecretPayload {
    secret: u64 = 0,
    tag:    u32 = 0,
}

fn test_molt_mask_drain() -> bool {
    var m = core::MoltSlot { .. };
    guard m.phase == core::MoltPhase.Free && m.generation == 1 &&
          m.ops_mask == 0 && m.cancel_mask == 0 else { return false; }
    let host_want = core::MOLT_OP_RX | core::MOLT_OP_TX | core::MOLT_OP_NOTIF |
        core::MOLT_OP_ACCEPT | core::MOLT_OP_POLL | core::MOLT_OP_CONNECT;
    let react_want = core::MOLT_OP_RX | core::MOLT_OP_TX | core::MOLT_OP_NOTIF;
    guard core::MOLT_HOST_DRAIN_MASK == host_want &&
          core::MOLT_REACTOR_DRAIN_MASK == react_want else { return false; }

    let gen1, ok_arm = core::molt_arm(m);
    guard ok_arm && gen1 == 1 && m.phase == core::MoltPhase.Live else { return false; }
    guard !core::molt_begin_op_bit(m, 0) &&
          core::molt_begin_op_bit(m, core::MOLT_OP_TX) &&
          core::molt_begin_op_bit(m, core::MOLT_OP_NOTIF) &&
          core::molt_begin_op_bit(m, core::MOLT_OP_NOTIF) &&
          core::molt_begin_op_bit(m, core::MOLT_OP_PBUF) &&
          core::molt_begin_op(m) else { return false; }
    guard core::molt_cancel_op_bit(m, core::MOLT_OP_NOTIF) &&
          !core::molt_cancel_op_bit(m, core::MOLT_OP_NOTIF) &&
          !core::molt_cancel_op_bit(m, core::MOLT_OP_ACCEPT) else { return false; }
    guard core::molt_begin_drain(m) && !core::molt_begin_drain(m) &&
          m.phase == core::MoltPhase.Draining &&
          !core::molt_begin_op(m) &&
          !core::molt_begin_op_bit(m, core::MOLT_OP_RX) &&
          !core::molt_reclaim(m) else { return false; }
    guard core::molt_finish_op_bit(m, core::MOLT_OP_TX) &&
          m.phase == core::MoltPhase.Draining &&
          !core::molt_can_reclaim(m) else { return false; }
    guard core::molt_finish_op_bit(m, core::MOLT_OP_NOTIF) &&
          core::molt_finish_op_bit(m, core::MOLT_OP_NOTIF) &&
          !core::molt_has_op(m.cancel_mask, core::MOLT_OP_NOTIF) &&
          m.phase == core::MoltPhase.Draining else { return false; }
    guard core::molt_finish_op_bit(m, core::MOLT_OP_PBUF) &&
          m.phase == core::MoltPhase.Draining &&
          !core::molt_can_reclaim(m) else { return false; }
    guard core::molt_finish_op(m) &&
          core::molt_can_reclaim(m) &&
          !core::molt_finish_op(m) &&
          !core::molt_finish_op_bit(m, core::MOLT_OP_PBUF) else { return false; }
    guard core::molt_reclaim(m) && m.phase == core::MoltPhase.Free &&
          m.generation == 2 && !core::molt_reclaim(m) else { return false; }

    var phase = core::MoltPhase.Live;
    var ops:    u8 = 0;
    var cancel: u8 = 0;
    core::molt_set_op(ops, core::MOLT_OP_TLS);
    guard !core::molt_mask_pending(ops, core::MOLT_HOST_DRAIN_MASK) else { return false; }
    core::molt_set_op(ops, core::MOLT_OP_NOTIF);
    core::molt_set_op(cancel, core::MOLT_OP_NOTIF);
    guard core::molt_begin_drain_mask(phase, ops, core::MOLT_HOST_DRAIN_MASK) &&
          phase == core::MoltPhase.Draining &&
          !core::molt_can_reclaim_mask(phase, ops, core::MOLT_HOST_DRAIN_MASK) else {
        return false;
    }
    core::molt_clear_op(ops, cancel, core::MOLT_OP_NOTIF);
    guard cancel == 0 && !core::molt_has_op(ops, core::MOLT_OP_NOTIF) &&
          core::molt_has_op(ops, core::MOLT_OP_TLS) else { return false; }
    phase = core::MoltPhase.Ready;
    return core::molt_can_reclaim_mask(phase, ops, core::MOLT_HOST_DRAIN_MASK);
}

fn test_molt_gen_wrap() -> bool {
    let u64_max: u64 = 0xFFFFFFFFFFFFFFFF;
    guard core::molt_next_gen(u64_max) == 1 && core::molt_next_gen(1) == 2 else {
        return false;
    }
    let u16_max: u16 = 65535;
    guard core::molt_next_gen_u16(u16_max) == 1 &&
          core::molt_next_gen_u16(0) == 1 &&
          core::molt_next_gen_u16(1) == 2 else { return false; }
    var m = core::MoltSlot { generation: u64_max, .. };
    let gen, ok = core::molt_arm(m);
    guard ok && gen == u64_max && core::molt_begin_drain(m) &&
          core::molt_reclaim(m) && m.generation == 1 &&
          m.phase == core::MoltPhase.Free else { return false; }
    var z = core::MoltSlot { generation: 0, .. };
    let zg, zok = core::molt_arm(z);
    return zok && zg == 1;
}

fn test_nest_freelist_and_hw() -> bool {
    var slots = [core::NestSlot<i64> { .. }; 3];
    var fs = core::NestFreeState { .. };
    let h0, ok0 = core::nest_acquire(slots[..], fs, 10);
    let h1, ok1 = core::nest_acquire(slots[..], fs, 20);
    let h2, ok2 = core::nest_acquire(slots[..], fs, 30);
    let _, ok_full = core::nest_acquire(slots[..], fs, 40);
    guard ok0 && ok1 && ok2 && !ok_full &&
          h0.slot_idx == 0 && h0.generation == 1 &&
          h1.slot_idx == 1 && h1.generation == 2 &&
          h2.slot_idx == 2 && h2.generation == 3 &&
          fs.hw_mark == 3 && fs.live_count == 3 &&
          fs.free_head == core::NEST_INVALID_IDX else { return false; }
    guard core::nest_begin_drain(slots[..], h0) &&
          core::nest_reclaim(slots[..], fs, h0) &&
          core::nest_begin_drain(slots[..], h2) &&
          core::nest_reclaim(slots[..], fs, h2) &&
          fs.free_head == 2 && slots[2].next_idx == 0 &&
          fs.live_count == 1 && fs.hw_mark == 3 else { return false; }
    let r2, ok_r2 = core::nest_acquire(slots[..], fs, 300);
    let r0, ok_r0 = core::nest_acquire(slots[..], fs, 100);
    guard ok_r2 && ok_r0 && r2.slot_idx == 2 && r0.slot_idx == 0 &&
          r2.generation == 4 && r0.generation == 5 &&
          fs.free_head == core::NEST_INVALID_IDX && fs.live_count == 3 &&
          core::nest_lookup(slots[..], h1) == 1 && slots[1].value == 20 else {
        return false;
    }
    return core::nest_begin_drain(slots[..], r2) && core::nest_reclaim(slots[..], fs, r2) &&
           core::nest_begin_drain(slots[..], r0) && core::nest_reclaim(slots[..], fs, r0) &&
           core::nest_begin_drain(slots[..], h1) && core::nest_reclaim(slots[..], fs, h1) &&
           fs.live_count == 0 && fs.hw_mark == 3;
}

fn test_nest_fifo() -> bool {
    var slots = [core::NestSlot<i64> { .. }; 3];
    var fs = core::NestFreeState { .. };
    var fifo = core::NestFifo { .. };
    let h0, ok0 = core::nest_acquire(slots[..], fs, 1);
    let h1, ok1 = core::nest_acquire(slots[..], fs, 2);
    let h2, ok2 = core::nest_acquire(slots[..], fs, 3);
    guard ok0 && ok1 && ok2 else { return false; }
    guard core::nest_fifo_push(slots[..], fifo, h0) &&
          core::nest_fifo_push(slots[..], fifo, h1) &&
          core::nest_fifo_push(slots[..], fifo, h2) &&
          fifo.head == 0 && fifo.tail == 2 else { return false; }
    guard !core::nest_fifo_push(slots[..], fifo, h2) &&
          !core::nest_fifo_push(slots[..], fifo, h0) else { return false; }
    guard core::nest_begin_drain(slots[..], h0) &&
          !core::nest_reclaim(slots[..], fs, h0) else { return false; }
    // Queued tail (h2) cannot be reclaimed or pushed into a second FIFO (#704).
    var fifo2 = core::NestFifo { .. };
    guard core::nest_begin_drain(slots[..], h2) &&
          !core::nest_reclaim(slots[..], fs, h2) &&
          !core::nest_fifo_push(slots[..], fifo2, h2) else { return false; }
    var wiped_tail = false;
    let ok_wt = core::nest_reclaim_with(slots[..], fs, h2) { v =>
        v = 0;
        wiped_tail = true;
    };
    guard !ok_wt && !wiped_tail else { return false; }
    let p0, okp0 = core::nest_fifo_pop(slots[..], fifo);
    let p1, okp1 = core::nest_fifo_pop(slots[..], fifo);
    let p2, okp2 = core::nest_fifo_pop(slots[..], fifo);
    let _, okp3 = core::nest_fifo_pop(slots[..], fifo);
    guard okp0 && okp1 && okp2 && !okp3 &&
          p0.slot_idx == 0 && p0.generation == h0.generation &&
          p1.slot_idx == 1 && p1.generation == h1.generation &&
          p2.slot_idx == 2 && p2.generation == h2.generation &&
          slots[2].next_idx == core::NEST_INVALID_IDX &&
          fifo.head == core::NEST_INVALID_IDX &&
          fifo.tail == core::NEST_INVALID_IDX else { return false; }
    guard core::nest_reclaim(slots[..], fs, h0) &&
          core::nest_begin_drain(slots[..], h1) && core::nest_reclaim(slots[..], fs, h1) &&
          core::nest_reclaim(slots[..], fs, h2) else { return false; }
    // Sole-node FIFO reclaim must also be rejected until popped; Free slots fail closed.
    let s0, oks0 = core::nest_acquire(slots[..], fs, 77);
    let s1, oks1 = core::nest_acquire(slots[..], fs, 88);
    guard oks0 && oks1 && core::nest_fifo_push(slots[..], fifo, s0) &&
          core::nest_begin_drain(slots[..], s0) &&
          !core::nest_reclaim(slots[..], fs, s0) else { return false; }
    let sp0, oksp0 = core::nest_fifo_pop(slots[..], fifo);
    guard oksp0 && sp0.slot_idx == s0.slot_idx && core::nest_reclaim(slots[..], fs, s0) else {
        return false;
    }
    var bad_fifo = core::NestFifo { head: s0.slot_idx as! i32, tail: s0.slot_idx as! i32 };
    let saved_next = slots[s0.slot_idx].next_idx;
    guard !core::nest_fifo_push(slots[..], bad_fifo, s1) &&
          slots[s0.slot_idx].next_idx == saved_next else { return false; }
    let _, ok_bad_pop = core::nest_fifo_pop(slots[..], bad_fifo);
    return !ok_bad_pop && slots[s0.slot_idx].next_idx == saved_next &&
           bad_fifo.head == core::NEST_INVALID_IDX && bad_fifo.tail == core::NEST_INVALID_IDX &&
           core::nest_begin_drain(slots[..], s1) && core::nest_reclaim(slots[..], fs, s1);
}

fn test_nest_zeroize_hook() -> bool {
    var slots = [core::NestSlot<SecretPayload> { .. }; 1];
    var fs = core::NestFreeState { .. };
    let h, ok = core::nest_acquire(slots[..], fs, SecretPayload { secret: 0xDEAD, tag: 7 });
    guard ok && slots[0].value.secret == 0xDEAD && slots[0].value.tag == 7 else {
        return false;
    }
    var wiped = false;
    let ok_live = core::nest_reclaim_with(slots[..], fs, h) { v =>
        v.secret = 0;
        v.tag = 0;
        wiped = true;
    };
    guard !ok_live && !wiped && slots[0].value.secret == 0xDEAD else { return false; }
    guard core::nest_begin_drain(slots[..], h) else { return false; }
    let ok_wipe = core::nest_reclaim_with(slots[..], fs, h) { v =>
        v.secret = 0;
        v.tag = 0;
        wiped = true;
    };
    guard ok_wipe else { return false; }
    return wiped && slots[0].value.secret == 0 && slots[0].value.tag == 0 &&
           slots[0].molt.phase == core::MoltPhase.Free && fs.live_count == 0;
}

fn test_nest_aba_reject() -> bool {
    var slots = [core::NestSlot<SecretPayload> { .. }; 2];
    var fs = core::NestFreeState { .. };
    var fifo = core::NestFifo { .. };
    let h0, ok0 = core::nest_acquire(slots[..], fs, SecretPayload { secret: 11, tag: 1 });
    let h1, ok1 = core::nest_acquire(slots[..], fs, SecretPayload { secret: 22, tag: 2 });
    guard ok0 && ok1 && core::nest_begin_op(slots[..], h0) &&
          core::nest_begin_op_bit(slots[..], h0, core::MOLT_OP_RX) &&
          core::nest_begin_drain(slots[..], h0) &&
          core::nest_finish_op(slots[..], h0) &&
          core::nest_finish_op_bit(slots[..], h0, core::MOLT_OP_RX) &&
          core::nest_reclaim(slots[..], fs, h0) else { return false; }
    guard core::nest_lookup(slots[..], h0) == -1 &&
          !core::nest_begin_op(slots[..], h0) &&
          !core::nest_begin_op_bit(slots[..], h0, core::MOLT_OP_TX) &&
          !core::nest_begin_drain(slots[..], h0) &&
          !core::nest_finish_op(slots[..], h0) &&
          !core::nest_finish_op_bit(slots[..], h0, core::MOLT_OP_TX) &&
          !core::nest_reclaim(slots[..], fs, h0) &&
          !core::nest_fifo_push(slots[..], fifo, h0) else { return false; }
    let h0_new, ok_rn = core::nest_acquire(slots[..], fs, SecretPayload { secret: 99, tag: 3 });
    guard ok_rn && h0_new.slot_idx == 0 && h0_new.generation == 3 else { return false; }
    var stale_wipe = false;
    let ok_stale = core::nest_reclaim_with(slots[..], fs, h0) { v =>
        v.secret = 0;
        stale_wipe = true;
    };
    guard !ok_stale && !stale_wipe && slots[0].value.secret == 99 else { return false; }
    let bad_zero = core::NestHandle { slot_idx: 0, generation: 0 };
    let bad_oob = core::NestHandle { slot_idx: 2, generation: 1 };
    let bad_neg = core::NestHandle { slot_idx: -1, generation: 1 };
    return core::nest_lookup(slots[..], h0) == -1 &&
           core::nest_lookup(slots[..], bad_zero) == -1 &&
           core::nest_lookup(slots[..], bad_oob) == -1 &&
           core::nest_lookup(slots[..], bad_neg) == -1 &&
           core::nest_lookup(slots[..], h0_new) == 0 &&
           core::nest_lookup(slots[..], h1) == 1;
}

fn test_nest_arena_local() -> bool {
    var arena = core::NestArena<i64> { max_live: 2, .. };
    let h0, ok0 = core::nest_arena_acquire(arena.items, arena.free, arena.max_live, 10);
    let h1, ok1 = core::nest_arena_acquire(arena.items, arena.free, arena.max_live, 20);
    let _, ok_cap = core::nest_arena_acquire(arena.items, arena.free, arena.max_live, 30);
    guard ok0 && ok1 && !ok_cap && arena.items.len == 2 &&
          arena.free.live_count == 2 else { return false; }
    guard core::nest_begin_drain(arena.items[..], h0) &&
          core::nest_reclaim(arena.items[..], arena.free, h0) else { return false; }
    let h0_new, ok_rn = core::nest_arena_acquire(arena.items, arena.free, arena.max_live, 99);
    return ok_rn && h0_new.slot_idx == 0 && h0_new.generation == 3 &&
           arena.items.len == 2 && arena.free.live_count == 2 &&
           core::nest_lookup(arena.items[..], h0_new) == 0 &&
           core::nest_lookup(arena.items[..], h1) == 1;
}

fn main() {
    let ok1 = test_molt_mask_drain();
    if ok1 { print("MOLT_MASK_DRAIN_OK\n"); }
    let ok2 = test_molt_gen_wrap();
    if ok2 { print("MOLT_GEN_WRAP_OK\n"); }
    let ok3 = test_nest_freelist_and_hw();
    if ok3 { print("NEST_FREELIST_AND_HW_OK\n"); }
    let ok4 = test_nest_fifo();
    if ok4 { print("NEST_FIFO_OK\n"); }
    let ok5 = test_nest_zeroize_hook();
    if ok5 { print("NEST_ZEROIZE_HOOK_OK\n"); }
    let ok6 = test_nest_aba_reject();
    if ok6 { print("NEST_ABA_REJECT_OK\n"); }
    let ok7 = test_nest_arena_local();
    if ok7 { print("NEST_ARENA_LOCAL_OK\n"); }
    assert(ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7);
    print("MOLT_NEST_CORE_ALL_OK\n");
}

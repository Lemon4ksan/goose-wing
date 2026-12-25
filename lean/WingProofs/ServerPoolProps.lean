-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.ServerPool` (generated from server/pool.goose).
-- Covers ConnectionTimer liveliness monotonicity, clock-skew safety, SyncHeadRelease, and InlineHandlerFuture.
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.ServerPool

namespace WingProofs.ServerPoolProps

open Hiss
open WingProofs.Gen.ServerPool

#guard (new_connection_timer 0 1000).half_deadline_ns == 15000000000
#guard (new_connection_timer 60000 1000).half_deadline_ns == 30000
#guard is_connection_tick_due (new_connection_timer 1000 500) 400 == false
#guard is_connection_tick_due (new_connection_timer 1000 500) 999 == false
#guard is_connection_tick_due (new_connection_timer 1000 500) 1000 == true

theorem sync_head_release_spec (shr : SyncHeadRelease) (consumed : Int64) :
    new_sync_head_release.head_buffer_released = false ∧
    new_sync_head_release.bytes_consumed = 0 ∧
    (mark_head_released shr consumed).head_buffer_released = true ∧
    (mark_head_released shr consumed).bytes_consumed = consumed := by
  exact ⟨rfl, rfl, rfl, rfl⟩

theorem inline_handler_future_spec (tag : UInt16) (fut : InlineHandlerFuture) :
    (new_inline_handler_future tag).vtable_tag = tag ∧
    (new_inline_handler_future tag).completed = false ∧
    (complete_inline_future fut).completed = true ∧
    (complete_inline_future fut).vtable_tag = fut.vtable_tag := by
  exact ⟨rfl, rfl, rfl, rfl⟩

theorem new_connection_timer_default_zero (now_ns : UInt64) :
    (new_connection_timer 0 now_ns).half_deadline_ns = 15000000000 ∧
    (new_connection_timer 0 now_ns).last_tick_mono_ns = now_ns ∧
    (new_connection_timer 0 now_ns).missed_ticks = 0 ∧
    (new_connection_timer 0 now_ns).in_flight_handler = false := by
  exact ⟨rfl, rfl, rfl, rfl⟩

theorem new_connection_timer_halves_nonzero (deadline_ns now_ns : UInt64) (h : deadline_ns ≠ 0) :
    (new_connection_timer deadline_ns now_ns).half_deadline_ns.toNat = deadline_ns.toNat / 2 := by
  unfold new_connection_timer
  dsimp only [Id.run, pure, Pure.pure]
  rw [beq_false_of_ne h]
  simp only [Bool.false_eq_true, ↓reduceIte, Hiss.shr_u64_nat_eq]
  change (deadline_ns.toBitVec >>> ((UInt64.ofNat (1 % 64)).toBitVec % 64)).toNat =
    deadline_ns.toNat / 2
  rw [BitVec.ushiftRight_eq',
    show ((UInt64.ofNat (1 % 64)).toBitVec % 64).toNat = 1 from by decide,
    BitVec.toNat_ushiftRight, Nat.shiftRight_eq_div_pow]
  change deadline_ns.toNat / 2 ^ 1 = deadline_ns.toNat / 2
  rw [Nat.pow_one]

theorem notify_request_start_end_spec (t : ConnectionTimer) :
    (notify_request_start t).active_req_seq = t.active_req_seq + 1 ∧
    (notify_request_start t).in_flight_handler = true ∧
    (notify_request_start t).missed_ticks = 0 ∧
    (notify_request_end (notify_request_start t)).in_flight_handler = false ∧
    (notify_request_end (notify_request_start t)).missed_ticks = 0 := by
  exact ⟨rfl, rfl, rfl, rfl, rfl⟩

-- Clock-skew defense: if `now_ns ≤ last_tick_mono_ns` and `half_deadline_ns > 0`, tick is never due.
theorem is_connection_tick_due_skew_safe (t : ConnectionTimer) (now_ns : UInt64)
    (hskew : now_ns ≤ t.last_tick_mono_ns) (hpos : t.half_deadline_ns > 0) :
    is_connection_tick_due t now_ns = false := by
  unfold is_connection_tick_due Hiss.max
  dsimp only [Id.run, pure, Pure.pure]
  have hmax : (if now_ns < t.last_tick_mono_ns then t.last_tick_mono_ns else now_ns) =
      t.last_tick_mono_ns := by
    split
    · rfl
    · rename_i hnot
      exact UInt64.le_antisymm hskew (UInt64.not_lt.mp hnot)
  rw [hmax, UInt64.sub_self]
  exact decide_eq_false (UInt64.not_le.mpr hpos)

theorem is_connection_tick_due_iff_of_ge (t : ConnectionTimer) (now_ns : UInt64)
    (hge : t.last_tick_mono_ns ≤ now_ns) :
    is_connection_tick_due t now_ns = true ↔
      t.half_deadline_ns.toNat ≤ now_ns.toNat - t.last_tick_mono_ns.toNat := by
  unfold is_connection_tick_due Hiss.max
  dsimp only [Id.run, pure, Pure.pure]
  have hnot : ¬(now_ns < t.last_tick_mono_ns) := UInt64.not_lt.mpr hge
  rw [ite_eq_right hnot, decide_eq_true_eq, ge_iff_le, UInt64.le_iff_toNat_le,
    UInt64.toNat_sub_of_le now_ns t.last_tick_mono_ns hge]

theorem is_connection_tick_due_monotone (t : ConnectionTimer) (t1 t2 : UInt64)
    (hle : t1 ≤ t2) (hdue : is_connection_tick_due t t1 = true) :
    is_connection_tick_due t t2 = true := by
  by_cases hpos : t.half_deadline_ns > 0
  · have hge1 : t.last_tick_mono_ns ≤ t1 := by
      by_cases h : t.last_tick_mono_ns ≤ t1
      · exact h
      · have hskew : t1 ≤ t.last_tick_mono_ns := UInt64.le_of_lt (UInt64.not_le.mp h)
        have hf := is_connection_tick_due_skew_safe t t1 hskew hpos
        rw [hdue] at hf; cases hf
    have hge2 : t.last_tick_mono_ns ≤ t2 := UInt64.le_trans hge1 hle
    have h1 := (is_connection_tick_due_iff_of_ge t t1 hge1).mp hdue
    apply (is_connection_tick_due_iff_of_ge t t2 hge2).mpr
    have hle_n := UInt64.le_iff_toNat_le.mp hle
    omega
  · have hz : t.half_deadline_ns = 0 := by
      have h0 : (0 : UInt64).toNat = 0 := rfl
      have := UInt64.le_iff_toNat_le.mp (UInt64.not_lt.mp hpos)
      exact UInt64.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq (by change t.half_deadline_ns.toNat = 0; omega))
    unfold is_connection_tick_due
    dsimp only [Id.run, pure, Pure.pure]
    rw [hz]
    exact decide_eq_true (UInt64.le_iff_toNat_le.mpr (Nat.zero_le _))

end WingProofs.ServerPoolProps

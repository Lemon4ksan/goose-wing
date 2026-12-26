-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import Hiss
import WingProofs.Gen.QuicMultipath

namespace WingProofs.QuicMultipathProps

open Hiss
open WingProofs.Gen.QuicMultipath

private def isBusySlot (pid : UInt64) (p : QuicMpPathSlot) : Bool :=
  (p.active && (p.path_id == pid)) && (p.lifecycle != QuicMpPathLifecycle.CidReady)

private theorem forIn_list_busy (xs : List QuicMpPathSlot) (pid : UInt64) :
    ForIn.forIn (m := Id) xs ((none : Option Bool), ()) (fun p _ =>
      if (p.active && (p.path_id == pid)) && (p.lifecycle != QuicMpPathLifecycle.CidReady) then
        pure (ForInStep.done (some true, ()))
      else pure (ForInStep.yield (none, ()))) =
    pure (if xs.any (isBusySlot pid) then some true else none, ()) := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    unfold isBusySlot
    cases h : ((x.active && (x.path_id == pid)) && (x.lifecycle != QuicMpPathLifecycle.CidReady))
    · simp only [List.forIn_cons, List.any_cons, h, Bool.false_eq_true, ite_false,
        Bool.false_or]
      exact ih
    · simp only [List.forIn_cons, List.any_cons, h, ite_true, Bool.true_or]; rfl

theorem mp_is_path_id_busy_in_slots_iff (mp : QuicMultipathState) (pid : UInt64) :
    mp_is_path_id_busy_in_slots mp pid = true ↔
      mp.paths.toList.any (isBusySlot pid) = true := by
  unfold mp_is_path_id_busy_in_slots
  rw [← Array.forIn_toList, forIn_list_busy]
  cases mp.paths.toList.any (isBusySlot pid) <;> simp [Id.run, pure, Pure.pure, Bind.bind]

theorem mp_is_path_id_busy_empty (mp : QuicMultipathState) (pid : UInt64)
    (he : mp.paths = #[]) :
    mp_is_path_id_busy_in_slots mp pid = false := by
  cases h : mp_is_path_id_busy_in_slots mp pid
  · rfl
  · exfalso
    have h2 := (mp_is_path_id_busy_in_slots_iff mp pid).mp h
    simp [he] at h2

theorem mp_find_path_slot_empty (mp : QuicMultipathState) (pid : UInt64)
    (he : mp.paths = #[]) :
    mp_find_path_slot mp pid = .ok (-1) := by
  unfold mp_find_path_slot
  have hrc : Hiss.rangeCount 0 (Hiss.len (#[] : Array QuicMpPathSlot)) = 0 := by decide
  simp only [he, hrc, Std.Legacy.Range.forIn_eq_forIn_range']
  simp [Hiss.bind_ok, pure, Except.pure]

private theorem forIn_skip_abandoned_monotone (rs : List QuicMpPathRange) (c : UInt64) :
    c.toNat ≤ (Id.run (ForIn.forIn (m := Id) rs c (fun r cand =>
      if (cand >= r.start) && (cand <= r.«end») then
        pure (ForInStep.yield (if r.«end» < 0xFFFFFFFFFFFFFFFF then r.«end» + 1 else 0xFFFFFFFFFFFFFFFF))
      else pure (ForInStep.yield cand)))).toNat := by
  induction rs generalizing c with
  | nil => exact Nat.le_refl _
  | cons r rs ih =>
    simp only [List.forIn_cons, Id.run, pure, Pure.pure, Bind.bind]
    cases hc : ((c >= r.start) && (c <= r.«end»))
    · simp only [Bool.false_eq_true, ite_false]
      exact ih c
    · simp only [ite_true]
      have hle : c.toNat ≤ r.«end».toNat := by
        simp only [Bool.and_eq_true, decide_eq_true_eq] at hc
        exact UInt64.le_iff_toNat_le.mp hc.2
      let c' : UInt64 := if r.«end» < 0xFFFFFFFFFFFFFFFF then r.«end» + 1 else 0xFFFFFFFFFFFFFFFF
      have hc' : c.toNat ≤ c'.toNat := by
        dsimp only [c']
        by_cases hlt : r.«end» < 0xFFFFFFFFFFFFFFFF
        · simp only [hlt, ite_true]
          have hlt' := UInt64.lt_iff_toNat_lt.mp hlt
          have hmax : (0xFFFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 64 - 1 := rfl
          rw [hmax] at hlt'
          have hadd := UInt64.toNat_add r.«end» 1
          have h1 : (1 : UInt64).toNat = 1 := rfl
          rw [h1] at hadd; omega
        · simp only [hlt, ite_false]
          have hmax : (0xFFFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 64 - 1 := rfl
          have hclt : c.toNat < 2 ^ 64 := c.toBitVec.isLt
          rw [hmax]; omega
      exact Nat.le_trans hc' (ih c')

theorem mp_skip_abandoned_ranges_monotone (mp : QuicMultipathState) (start_id : UInt64) :
    start_id ≤ mp_skip_abandoned_ranges mp start_id := by
  rw [UInt64.le_iff_toNat_le]
  unfold mp_skip_abandoned_ranges
  dsimp only
  have h := forIn_skip_abandoned_monotone mp.abandoned_ranges.toList start_id
  simpa [Array.forIn_toList, Id.run, pure, Pure.pure, Bind.bind] using h

private theorem forIn_advance_busy_monotone (ps : List QuicMpPathSlot) (c : UInt64) :
    c.toNat ≤ (Id.run (ForIn.forIn (m := Id) ps c (fun p cand =>
      if (p.active && (p.path_id == cand)) && (p.lifecycle != QuicMpPathLifecycle.CidReady) then
        pure (ForInStep.yield (if p.path_id < 0xFFFFFFFFFFFFFFFF then p.path_id + 1 else 0xFFFFFFFFFFFFFFFF))
      else pure (ForInStep.yield cand)))).toNat := by
  induction ps generalizing c with
  | nil => exact Nat.le_refl _
  | cons p ps ih =>
    simp only [List.forIn_cons, Id.run, pure, Pure.pure, Bind.bind]
    cases hc : ((p.active && (p.path_id == c)) && (p.lifecycle != QuicMpPathLifecycle.CidReady))
    · simp only [Bool.false_eq_true, ite_false]
      exact ih c
    · simp only [ite_true]
      have heq : p.path_id = c := by
        simp only [Bool.and_eq_true, beq_iff_eq] at hc
        exact hc.1.2
      let c' : UInt64 := if p.path_id < 0xFFFFFFFFFFFFFFFF then p.path_id + 1 else 0xFFFFFFFFFFFFFFFF
      have hc' : c.toNat ≤ c'.toNat := by
        dsimp only [c']
        by_cases hlt : p.path_id < 0xFFFFFFFFFFFFFFFF
        · simp only [hlt, ite_true]
          have hlt' := UInt64.lt_iff_toNat_lt.mp hlt
          have hmax : (0xFFFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 64 - 1 := rfl
          rw [hmax] at hlt'
          have hadd := UInt64.toNat_add p.path_id 1
          have h1 : (1 : UInt64).toNat = 1 := rfl
          rw [h1] at hadd; rw [← heq]; omega
        · simp only [hlt, ite_false]
          have hmax : (0xFFFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 64 - 1 := rfl
          have hclt : c.toNat < 2 ^ 64 := c.toBitVec.isLt
          rw [hmax]; omega
      exact Nat.le_trans hc' (ih c')

theorem mp_advance_past_busy_slot_monotone (mp : QuicMultipathState) (start_id : UInt64) :
    start_id ≤ mp_advance_past_busy_slot mp start_id := by
  rw [UInt64.le_iff_toNat_le]
  unfold mp_advance_past_busy_slot
  dsimp only
  have h := forIn_advance_busy_monotone mp.paths.toList start_id
  simpa [Array.forIn_toList, Id.run, pure, Pure.pure, Bind.bind] using h

theorem mp_is_slot_abandoned_iff (slot : QuicMpPathSlot) :
    mp_is_slot_abandoned slot = true ↔
      slot.local_abandoned = true ∨
      slot.remote_abandoned = true ∨
      slot.lifecycle = QuicMpPathLifecycle.Draining ∨
      slot.lifecycle = QuicMpPathLifecycle.Abandoned := by
  unfold mp_is_slot_abandoned
  simp [Id.run, pure, Pure.pure, or_assoc]

#guard mp_find_next_open_path_id {} == 1

private theorem forIn_range'_yield {α : Type} (s n : Nat) (init : α)
    (f : Nat → α → Id (ForInStep α))
    (hy : ∀ k, s ≤ k → k < s + n → f k init = pure (ForInStep.yield init)) :
    ForIn.forIn (m := Id) (List.range' s n) init f = pure init := by
  induction n generalizing s with
  | zero => rfl
  | succ m ih =>
    simp only [List.range'_succ, List.forIn_cons]
    have h0 := hy s (Nat.le_refl s) (by omega)
    simp only [h0, pure, Pure.pure, Bind.bind]
    exact ih (s + 1) (fun k h1 h2 => hy k (by omega) (by omega))

private theorem forIn_range_yield {α : Type} (n : Nat) (init : α)
    (f : Nat → α → Id (ForInStep α))
    (hy : ∀ k < n, f k init = pure (ForInStep.yield init)) :
    ForIn.forIn (m := Id) [0 : n] init f = pure init := by
  rw [Std.Legacy.Range.forIn_eq_forIn_range']
  have hsz : ([0 : n] : Std.Legacy.Range).size = n := by
    unfold Std.Legacy.Range.size
    change (n - 0 + 1 - 1) / 1 = n
    omega
  change ForIn.forIn (m := Id) (List.range' 0 ([0 : n] : Std.Legacy.Range).size) init f = pure init
  rw [hsz]
  exact forIn_range'_yield 0 n init f (fun k _ hk => hy k (by omega))

theorem mp_find_next_open_path_id_all_low_abandoned_ge_64 (mp : QuicMultipathState)
    (hmask : mp.abandoned_mask_low = 0xFFFFFFFFFFFFFFFF) (hpaths : mp.paths = #[])
    (hfloor : mp.has_abandoned_floor = false) :
    64 ≤ mp_find_next_open_path_id mp := by
  unfold mp_find_next_open_path_id
  have hrc1 : Hiss.rangeCount 1 64 = 63 := by decide
  have hrc2 : Hiss.rangeCount 0 (Hiss.len (#[] : Array QuicMpPathSlot) + 1) = 1 := by decide
  have hbit : ∀ k : Nat, k < 63 →
      (!(((0xFFFFFFFFFFFFFFFF : UInt64) &&& Hiss.shl (1 : UInt64) (Hiss.cast ((1 : Int64) + Int64.ofNat k) : UInt64)) != 0)) = false := by
    intro k hk
    have hstep : ∀ n : Fin 63,
        (!(((0xFFFFFFFFFFFFFFFF : UInt64) &&& Hiss.shl (1 : UInt64) (Hiss.cast ((1 : Int64) + Int64.ofNat n.val) : UInt64)) != 0)) = false := by
      decide
    exact hstep ⟨k, hk⟩
  have hmono : (64 : UInt64) ≤
      mp_advance_past_busy_slot mp (mp_skip_abandoned_ranges mp 64) :=
    UInt64.le_trans (mp_skip_abandoned_ranges_monotone mp 64)
      (mp_advance_past_busy_slot_monotone mp _)
  have hrc2' : Hiss.rangeCount 0 (Hiss.len mp.paths + 1) = 1 := by rw [hpaths]; exact hrc2
  have hsz1 : ([0 : 1] : Std.Legacy.Range).size = 1 := rfl
  rw [hrc1]
  rw [forIn_range_yield 63 (none, ()) _ (fun k hk => by
    dsimp only; rw [hmask]; have hb := hbit k hk
    simp only [hb, Bool.false_and, Bool.false_eq_true, ite_false])]
  simp only [Id.run, pure, Pure.pure, Bind.bind, hfloor, Bool.false_and, Bool.false_eq_true,
    ite_false, hrc2', Std.Legacy.Range.forIn_eq_forIn_range', hsz1, List.range'_succ,
    List.range'_zero, List.forIn_cons, List.forIn_nil]
  by_cases heq : (mp_advance_past_busy_slot mp (mp_skip_abandoned_ranges mp 64) == 64) = true
  · simp only [heq, ite_true]; exact hmono
  · simp only [heq]; exact hmono

end WingProofs.QuicMultipathProps

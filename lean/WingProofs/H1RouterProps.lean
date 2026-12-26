-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import Hiss
import WingProofs.Gen.H1Router

namespace WingProofs.H1RouterProps

open Hiss
open WingProofs.Gen.H1Router

theorem is_better_route_candidate_no_best (best_idx : Int64) (best_prio prio : UInt8)
    (best_head exact_m : Bool) (hneg : best_idx < 0) :
    is_better_route_candidate best_idx best_prio best_head prio exact_m = true := by
  unfold is_better_route_candidate
  simp [hneg, Id.run, pure, Pure.pure]

theorem is_better_route_candidate_exact_beats_head_fallback (best_idx : Int64)
    (best_prio prio : UInt8) (hnn : ¬(best_idx < 0)) :
    is_better_route_candidate best_idx best_prio true prio true = true := by
  unfold is_better_route_candidate
  simp [hnn, Id.run, pure, Pure.pure]

theorem is_better_route_candidate_head_never_beats_exact (best_idx : Int64)
    (best_prio prio : UInt8) (hnn : ¬(best_idx < 0)) :
    is_better_route_candidate best_idx best_prio false prio false = false := by
  unfold is_better_route_candidate
  simp [hnn, Id.run, pure, Pure.pure]

theorem is_better_route_candidate_same_tier_strict_prio (best_idx : Int64)
    (best_prio prio : UInt8) (best_head : Bool) (hnn : ¬(best_idx < 0)) :
    is_better_route_candidate best_idx best_prio best_head prio (!best_head) =
      decide (prio > best_prio) := by
  unfold is_better_route_candidate
  cases best_head <;> simp [hnn, Id.run, pure, Pure.pure]

theorem is_better_route_candidate_irreflexive (best_idx : Int64) (prio : UInt8) (exact_m : Bool)
    (hnn : ¬(best_idx < 0)) :
    is_better_route_candidate best_idx prio (!exact_m) prio exact_m = false := by
  unfold is_better_route_candidate
  have hnotgt : ¬(prio > prio) := by
    rw [gt_iff_lt, UInt8.lt_iff_toNat_lt]; omega
  cases exact_m <;> simp [hnn, hnotgt, Id.run, pure, Pure.pure]

theorem inspect_pattern_segment_short_literal (seg : Array UInt8) (hshort : seg.size < 2) :
    inspect_pattern_segment seg = .ok (#[], false, false) := by
  unfold inspect_pattern_segment
  have hnotge : ¬(Hiss.len seg ≥ 2) := by
    rw [ge_iff_le, Int64.le_iff_toInt_le, Hiss.int64_len_toInt seg (by omega)]
    have h2 : (2 : Int64).toInt = 2 := rfl; rw [h2]; omega
  simp [hnotge, pure, Except.pure]

theorem inspect_pattern_segment_colon_param (seg : Array UInt8)
    (hge : 2 ≤ seg.size) (hlen : seg.size < 2 ^ 63)
    (h0 : seg[0] = 58) :
    inspect_pattern_segment seg = .ok (seg.extract 1 seg.size, true, false) := by
  unfold inspect_pattern_segment
  have hge2 : Hiss.len seg ≥ 2 := by
    rw [ge_iff_le, Int64.le_iff_toInt_le, Hiss.int64_len_toInt seg hlen]
    have h2 : (2 : Int64).toInt = 2 := rfl; rw [h2]; omega
  have hg0 : Hiss.get seg 0 = .ok 58 := by
    rw [Hiss.get_of_bounds seg 0 (by decide) (by change 0 < seg.size; omega)]
    exact congrArg Except.ok h0
  have hslice : Hiss.slice seg 1 (Hiss.len seg) = .ok (seg.extract 1 seg.size) := by
    unfold Hiss.slice
    have h1i : (1 : Int64).toInt = 1 := rfl
    have hli : (Hiss.len seg).toInt = (seg.size : Int) := Hiss.int64_len_toInt seg hlen
    have h1le : (1 : Int) ≤ (seg.size : Int) := by omega
    simp [h1i, hli, h1le]
  simp [hge2, hg0, hslice, Hiss.bind_ok, pure, Except.pure]

theorem inspect_pattern_segment_star_wildcard (seg : Array UInt8)
    (hge : 2 ≤ seg.size) (hlen : seg.size < 2 ^ 63)
    (h0 : seg[0] = 42) :
    inspect_pattern_segment seg = .ok (seg.extract 1 seg.size, false, true) := by
  unfold inspect_pattern_segment
  have hge2 : Hiss.len seg ≥ 2 := by
    rw [ge_iff_le, Int64.le_iff_toInt_le, Hiss.int64_len_toInt seg hlen]
    have h2 : (2 : Int64).toInt = 2 := rfl; rw [h2]; omega
  have hg0 : Hiss.get seg 0 = .ok 42 := by
    rw [Hiss.get_of_bounds seg 0 (by decide) (by change 0 < seg.size; omega)]
    exact congrArg Except.ok h0
  have hslice : Hiss.slice seg 1 (Hiss.len seg) = .ok (seg.extract 1 seg.size) := by
    unfold Hiss.slice
    have h1i : (1 : Int64).toInt = 1 := rfl
    have hli : (Hiss.len seg).toInt = (seg.size : Int) := Hiss.int64_len_toInt seg hlen
    have h1le : (1 : Int) ≤ (seg.size : Int) := by omega
    simp [h1i, hli, h1le]
  simp [hge2, hg0, hslice, Hiss.bind_ok, pure, Except.pure]

theorem inspect_pattern_segment_brace_vectors :
    inspect_pattern_segment #[123, 105, 100, 125] = .ok (#[105, 100], true, false) ∧
    inspect_pattern_segment #[123, 42, 112, 125] = .ok (#[112], false, true) ∧
    inspect_pattern_segment #[117, 115, 101, 114, 115] = .ok (#[], false, false) := by
  decide

theorem pop_last_path_segment_empty :
    pop_last_path_segment #[] = .ok #[] := by
  unfold pop_last_path_segment
  have h0 : ¬(Hiss.len (#[] : Array UInt8) > 0) := by decide
  simp [h0, pure, Except.pure]

theorem param_by_name_zero_len_false (params : RouteParams) (name path : Array UInt8)
    (h0 : params.len ≤ 0) :
    param_by_name params name path = .ok (#[], false) := by
  unfold param_by_name MAX_H1_ROUTE_PARAMS
  have hmin : Hiss.min params.len 8 = params.len := by
    unfold Hiss.min
    have hnot : ¬((8 : Int64) < params.len) := by
      rw [Int64.lt_iff_toInt_lt]
      have hle := Int64.le_iff_toInt_le.mp h0
      have h8 : (8 : Int64).toInt = 8 := rfl
      have h0i : (0 : Int64).toInt = 0 := rfl
      rw [h0i] at hle; rw [h8]; omega
    simp [hnot]
  have hrc : Hiss.rangeCount 0 params.len = 0 := by
    unfold Hiss.rangeCount
    have hle := Int64.le_iff_toInt_le.mp h0
    have h0i : (0 : Int64).toInt = 0 := rfl
    rw [h0i] at hle
    simp [h0i, hle]
  dsimp only
  rw [hmin, hrc, Std.Legacy.Range.forIn_eq_forIn_range']
  simp [Hiss.bind_ok, pure, Except.pure]

#guard pop_last_path_segment #[47, 97, 47, 98] == .ok #[47, 97]
#guard pop_last_path_segment #[47, 97] == .ok #[]

end WingProofs.H1RouterProps

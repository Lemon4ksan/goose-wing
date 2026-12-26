-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import Hiss
import WingProofs.Gen.ProxyLb

namespace WingProofs.ProxyLbProps

open Hiss
open WingProofs.Gen.ProxyLb

private theorem forIn_list_bool_guard {α : Type} (xs : List α) (P : α → Bool) :
    ForIn.forIn (m := Id) xs ((none : Option Bool), ()) (fun b _ =>
      if !P b then pure (ForInStep.done (some false, ()))
      else pure (ForInStep.yield (none, ()))) =
    pure (if xs.all P then none else some false, ()) := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    cases hpx : P x
    · simp only [List.forIn_cons, List.all_cons, hpx, Bool.not_false, ite_true, Bool.false_and]
      rfl
    · simp only [List.forIn_cons, List.all_cons, hpx, Bool.not_true, Bool.false_eq_true, ite_false,
        Bool.true_and]
      exact ih

theorem is_valid_upstream_host_empty :
    is_valid_upstream_host #[] = false := by
  decide

theorem is_valid_upstream_host_iff (host : Array UInt8) (hlen : host.size < 2 ^ 63) :
    is_valid_upstream_host host = true ↔
      host.size > 0 ∧
      host.toList.all (fun b =>
        (((((((b > 0x20) && (b < 0x7F)) && (b != 47)) && (b != 63)) && (b != 35)) &&
          (b != 92)) && (b != 64)) && (b != 44)) = true := by
  unfold is_valid_upstream_host
  have hlen_gt : (Hiss.len host > 0) ↔ host.size > 0 := by
    rw [gt_iff_lt, Int64.lt_iff_toInt_lt, Hiss.int64_len_toInt host hlen]
    have h0 : (0 : Int64).toInt = 0 := rfl
    rw [h0]; omega
  by_cases hsz : host.size > 0
  · have hpos : Hiss.len host > 0 := hlen_gt.mpr hsz
    simp only [hpos, decide_true, Bool.not_true, Bool.false_eq_true, ite_false]
    rw [← Array.forIn_toList, forIn_list_bool_guard]
    cases hall : host.toList.all _ <;> simp [hsz, Id.run, pure, Pure.pure, Bind.bind]
  · have hnotpos : ¬(Hiss.len host > 0) := mt hlen_gt.mp hsz
    simp only [Id.run, pure, Pure.pure, Bind.bind, hnotpos, decide_false, Bool.not_false, ite_true]
    constructor
    · intro h; cases h
    · intro ⟨h, _⟩; exact absurd h hsz

theorem is_valid_upstream_host_rejects_crlf_and_delims (host : Array UInt8)
    (hlen : host.size < 2 ^ 63) (b : UInt8) (hmem : b ∈ host.toList)
    (hbad : b ≤ 0x20 ∨ b ≥ 0x7F ∨ b = 47 ∨ b = 63 ∨ b = 35 ∨ b = 92 ∨ b = 64 ∨ b = 44) :
    is_valid_upstream_host host = false := by
  cases h : is_valid_upstream_host host
  · rfl
  · exfalso
    have ⟨_, hall⟩ := (is_valid_upstream_host_iff host hlen).mp h
    have hb := List.all_eq_true.mp hall b hmem
    simp only [Bool.and_eq_true, decide_eq_true_eq, bne_iff_ne, gt_iff_lt,
      UInt8.lt_iff_toNat_lt] at hb
    rcases hbad with h1 | h2 | rfl | rfl | rfl | rfl | rfl | rfl
    · have := UInt8.le_iff_toNat_le.mp h1; omega
    · have := UInt8.le_iff_toNat_le.mp h2; omega
    · exact hb.1.1.1.1.1.2 rfl
    · exact hb.1.1.1.1.2 rfl
    · exact hb.1.1.1.2 rfl
    · exact hb.1.1.2 rfl
    · exact hb.1.2 rfl
    · exact hb.2 rfl

theorem is_backend_routable_iff (target : UpstreamTarget) (now_ms : Int64) :
    is_backend_routable target now_ms = true ↔
      target.draining = false ∧
      ¬(target.ejected_until_ms > 0 ∧ now_ms < target.ejected_until_ms) ∧
      (target.is_healthy = true ∨ target.health_state = UpstreamHealthState.Probing) := by
  unfold is_backend_routable
  simp only [Id.run, pure, Pure.pure]
  cases hdr : target.draining
  · simp only [Bool.not_false, Bool.not_true, Bool.false_eq_true, ite_false]
    by_cases hej : target.ejected_until_ms > 0 ∧ now_ms < target.ejected_until_ms
    · simp only [hej.1, hej.2, decide_true, Bool.and_self, ite_true]
      constructor
      · intro h; cases h
      · intro ⟨_, hnot, _⟩; exact False.elim (hnot ⟨trivial, trivial⟩)
    · have hcond : ((target.ejected_until_ms > 0) && (now_ms < target.ejected_until_ms)) = false := by
        cases h1 : decide (target.ejected_until_ms > 0)
        · simp
        · cases h2 : decide (now_ms < target.ejected_until_ms)
          · simp
          · exfalso; exact hej ⟨of_decide_eq_true h1, of_decide_eq_true h2⟩
      simp only [hcond, Bool.false_eq_true, ite_false, Bool.or_eq_true, beq_iff_eq]
      exact ⟨fun h => ⟨trivial, hej, h⟩, fun ⟨_, _, h⟩ => h⟩
  · simp only [Bool.not_true, Bool.not_false, ite_true]
    constructor
    · intro h; cases h
    · intro ⟨h, _, _⟩; cases h

theorem is_backend_routable_draining_false (target : UpstreamTarget) (now_ms : Int64)
    (hdr : target.draining = true) :
    is_backend_routable target now_ms = false := by
  unfold is_backend_routable
  simp [Id.run, pure, Pure.pure, hdr]

theorem is_backend_routable_ejected_false (target : UpstreamTarget) (now_ms : Int64)
    (he1 : target.ejected_until_ms > 0) (he2 : now_ms < target.ejected_until_ms) :
    is_backend_routable target now_ms = false := by
  cases h : is_backend_routable target now_ms
  · rfl
  · exfalso
    have ⟨_, hnot, _⟩ := (is_backend_routable_iff target now_ms).mp h
    exact hnot ⟨he1, he2⟩

theorem is_backend_routable_probing_allowed (target : UpstreamTarget) (now_ms : Int64)
    (hdr : target.draining = false)
    (hnej : ¬(target.ejected_until_ms > 0 ∧ now_ms < target.ejected_until_ms))
    (hpr : target.health_state = UpstreamHealthState.Probing) :
    is_backend_routable target now_ms = true :=
  (is_backend_routable_iff target now_ms).mpr ⟨hdr, hnej, Or.inr hpr⟩

theorem is_valid_probe_path_empty :
    is_valid_probe_path #[] = .ok false := by
  decide

private theorem forIn_list_res_bool_guard {α : Type} (xs : List α) (P : α → Bool) :
    ForIn.forIn (m := Res) xs ((none : Option Bool), ()) (fun b _ =>
      if !P b then Except.ok (ForInStep.done (some false, ()))
      else Except.ok (ForInStep.yield (none, ()))) =
    .ok (if xs.all P then none else some false, ()) := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    cases hpx : P x
    · simp only [List.forIn_cons, List.all_cons, hpx, Bool.not_false, ite_true, Bool.false_and]
      rfl
    · simp only [List.forIn_cons, List.all_cons, hpx, Bool.not_true, Bool.false_eq_true, ite_false,
        Bool.true_and, Hiss.bind_ok]
      exact ih

theorem is_valid_probe_path_never_errors (path : Array UInt8) (hlen : path.size < 2 ^ 63) :
    ∃ ok, is_valid_probe_path path = .ok ok := by
  unfold is_valid_probe_path
  have hlen_gt : (Hiss.len path > 0) ↔ path.size > 0 := by
    rw [gt_iff_lt, Int64.lt_iff_toInt_lt, Hiss.int64_len_toInt path hlen]
    have h0 : (0 : Int64).toInt = 0 := rfl
    rw [h0]; omega
  by_cases hsz : path.size > 0
  · have hpos : Hiss.len path > 0 := hlen_gt.mpr hsz
    have hget : Hiss.get path 0 = .ok path[0] :=
      Hiss.get_of_bounds path 0 (by decide) (by simpa using hsz)
    simp only [hpos, ite_true, hget, Hiss.bind_ok, pure, Except.pure]
    cases hslash : (path[0] == 47)
    · simp only [Bool.not_false, ite_true]
      exact ⟨false, rfl⟩
    · simp only [Bool.not_true, Bool.false_eq_true, ite_false]
      rw [← Array.forIn_toList, forIn_list_res_bool_guard]
      cases path.toList.all _ <;> exact ⟨_, rfl⟩
  · have hnotpos : ¬(Hiss.len path > 0) := mt hlen_gt.mp hsz
    simp only [hnotpos, ite_false, pure, Except.pure,
      Hiss.bind_ok, Bool.not_false, ite_true]
    exact ⟨false, rfl⟩

theorem is_valid_probe_path_requires_leading_slash (path : Array UInt8) (hlen : path.size < 2 ^ 63)
    (hpos : 0 < path.size) (hne : path[0] ≠ 47) :
    is_valid_probe_path path = .ok false := by
  unfold is_valid_probe_path
  have hgt : Hiss.len path > 0 := by
    rw [gt_iff_lt, Int64.lt_iff_toInt_lt, Hiss.int64_len_toInt path hlen]
    have h0 : (0 : Int64).toInt = 0 := rfl
    rw [h0]; omega
  have hget : Hiss.get path 0 = .ok path[0] :=
    Hiss.get_of_bounds path 0 (by decide) (by simpa using hpos)
  have hbeq : (path[0] == 47) = false := beq_false_of_ne hne
  simp only [hgt, ite_true, hget, Hiss.bind_ok, hbeq, pure, Except.pure,
    Bool.not_false, ite_true]

theorem is_valid_probe_reason_phrase_iff (reason : Array UInt8) :
    is_valid_probe_reason_phrase reason = true ↔
      reason.toList.all (fun b => (((b >= 0x20) && (b <= 0x7E)) || (b >= 0x80)) || (b == 9)) = true := by
  unfold is_valid_probe_reason_phrase
  rw [← Array.forIn_toList, forIn_list_bool_guard]
  cases reason.toList.all _ <;> simp [Id.run, pure, Pure.pure, Bind.bind]

theorem is_valid_probe_reason_phrase_rejects_crlf_del (reason : Array UInt8) (b : UInt8)
    (hmem : b ∈ reason.toList) (hbad : b = 13 ∨ b = 10 ∨ b = 0 ∨ b = 0x7F) :
    is_valid_probe_reason_phrase reason = false := by
  cases h : is_valid_probe_reason_phrase reason
  · rfl
  · exfalso
    have hall := (is_valid_probe_reason_phrase_iff reason).mp h
    have hb := List.all_eq_true.mp hall b hmem
    rcases hbad with rfl | rfl | rfl | rfl <;> cases hb

theorem is_target_concurrency_saturated_iff (target : UpstreamTarget) (max_conns : Int32) :
    is_target_concurrency_saturated target max_conns = true ↔
      max_conns.toInt > 0 ∧ target.active_conns.toInt > max_conns.toInt := by
  unfold is_target_concurrency_saturated
  simp only [Id.run, pure, Pure.pure]
  by_cases hm : max_conns > 0
  · have hm' : max_conns.toInt > 0 := by
      have := Int32.lt_iff_toInt_lt.mp (gt_iff_lt.mp hm)
      have h0 : (0 : Int32).toInt = 0 := rfl
      rw [h0] at this; exact this
    simp only [hm, decide_true, Bool.not_true, Bool.false_eq_true, ite_false, decide_eq_true_eq,
      gt_iff_lt, Int32.lt_iff_toInt_lt]
    exact ⟨fun h => ⟨hm', h⟩, fun ⟨_, h⟩ => h⟩
  · have hm' : ¬(max_conns.toInt > 0) := by
      intro hlt; apply hm
      rw [gt_iff_lt, Int32.lt_iff_toInt_lt]
      have h0 : (0 : Int32).toInt = 0 := rfl
      rw [h0]; exact hlt
    simp only [hm, decide_false, Bool.not_false, ite_true]
    constructor
    · intro h; cases h
    · intro ⟨h, _⟩; exact absurd h hm'

end WingProofs.ProxyLbProps

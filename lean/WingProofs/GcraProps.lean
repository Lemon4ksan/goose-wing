-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.Gcra` (translated from goose-wing/core/time/gcra.goose).
import Std.Tactic.BVDecide
import WingProofs.Gen.Gcra

namespace WingProofs.GcraProps

open Hiss
open WingProofs.Gen.Gcra

private theorem shr_u64_63 (x : UInt64) : Hiss.shr x 63 = x >>> 63 := by
  rw [shr_u64_nat_eq]; rfl

private theorem ct_lt_u64_spec (a b : UInt64) :
    ct_lt_u64 a b = if a < b then 1 else 0 := by
  simp only [ct_lt_u64, shr_u64_63, Id.run, pure, Pure.pure]
  bv_decide

private theorem ct_mask_u64_spec (bit : UInt64) :
    ct_mask_u64 bit = if (bit &&& 1) == 1 then 0xFFFFFFFFFFFFFFFF else 0 := by
  simp only [ct_mask_u64, id, Id.run, pure, Pure.pure]
  bv_decide

private theorem ct_max_u64_spec (a b : UInt64) :
    ct_max_u64 a b = if b < a then a else b := by
  simp only [ct_max_u64, ct_mask_u64_spec, ct_lt_u64_spec, ct_select_u64, Id.run, pure, Pure.pure]
  bv_decide

private theorem add_sat_u64_toNat (a b : UInt64) :
    (add_sat_u64 a b).toNat = Nat.min (a.toNat + b.toNat) (2 ^ 64 - 1) := by
  have h : add_sat_u64 a b = if (a + b) < a then 0xFFFFFFFFFFFFFFFF else a + b := by
    simp only [add_sat_u64, sat_mask_u64, ct_lt_u64_spec, Id.run, pure, Pure.pure]
    bv_decide
  rw [h]
  have ha : a.toNat < 2 ^ 64 := a.toBitVec.isLt
  have hb : b.toNat < 2 ^ 64 := b.toBitVec.isLt
  by_cases hov : 2 ^ 64 ≤ a.toNat + b.toNat
  · have hlt : (a + b) < a := UInt64.lt_iff_toNat_lt.mpr (by rw [UInt64.toNat_add]; omega)
    rw [if_pos hlt, show (0xFFFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 64 - 1 by decide]
    simp only [Nat.min_def]; split <;> omega
  · have hge : ¬ ((a + b) < a) := fun hl => by
      have := UInt64.lt_iff_toNat_lt.mp hl; rw [UInt64.toNat_add] at this; omega
    rw [if_neg hge, UInt64.toNat_add]
    simp only [Nat.min_def]; split <;> omega

private theorem sub_sat_u64_toNat (a b : UInt64) :
    (sub_sat_u64 a b).toNat = a.toNat - b.toNat := by
  have h : sub_sat_u64 a b = if a < b then 0 else a - b := by
    simp only [sub_sat_u64, sat_mask_u64, ct_lt_u64_spec, Id.run, pure, Pure.pure]
    bv_decide
  rw [h]
  have ha : a.toNat < 2 ^ 64 := a.toBitVec.isLt
  have hb : b.toNat < 2 ^ 64 := b.toBitVec.isLt
  by_cases hlt : a.toNat < b.toNat
  · rw [if_pos (UInt64.lt_iff_toNat_lt.mpr hlt), UInt64.toNat_zero]; omega
  · have hge : ¬ (a < b) := fun hl => hlt (UInt64.lt_iff_toNat_lt.mp hl)
    rw [if_neg hge]
    change (a.toBitVec - b.toBitVec).toNat = a.toNat - b.toNat
    have ha' : a.toBitVec.toNat = a.toNat := rfl
    have hb' : b.toBitVec.toNat = b.toNat := rfl
    rw [BitVec.toNat_sub, ha', hb']; omega

private theorem int_tdiv_nat_eq (a b : Nat) :
    Int.tdiv (a : Int) (b : Int) = ((a / b : Nat) : Int) := by
  rw [Int.tdiv_eq_ediv_of_nonneg (Int.natCast_nonneg a)]
  exact (Int.natCast_ediv a b).symm

private theorem hiss_div_u64_pos (n d : UInt64) (hd : 0 < d.toNat) :
    Hiss.div n d = .ok (UInt64.ofNat (n.toNat / d.toNat)) := by
  have hdne : (d.toNat : Int) ≠ 0 := by omega
  unfold Hiss.div
  simp only [GooseInt.toInt, GooseInt.signed, GooseInt.ofIntWrap, hdne, beq_iff_eq,
    Bool.false_and, ↓reduceIte]
  apply congrArg Except.ok
  have heq : (BitVec.ofInt 64 (Int.tdiv (n.toNat : Int) (d.toNat : Int))).toNat =
      (UInt64.ofNat (n.toNat / d.toNat)).toNat := by
    rw [int_tdiv_nat_eq, BitVec.ofInt_natCast]
    simp [BitVec.toNat_ofNat]
  rw [← UInt64.toNat_inj]
  exact heq

private theorem hiss_max_ge_right (a b : UInt64) : b ≤ Hiss.max a b := by
  unfold Hiss.max
  split
  · exact UInt64.le_iff_toNat_le.mpr (Nat.le_refl _)
  · rename_i h
    have hnot : ¬ (a.toNat < b.toNat) := fun hl => h (UInt64.lt_iff_toNat_lt.mpr hl)
    exact UInt64.le_iff_toNat_le.mpr (by omega)

private theorem hiss_min_le_right (a b : UInt64) : Hiss.min a b ≤ b := by
  unfold Hiss.min
  split
  · exact UInt64.le_iff_toNat_le.mpr (Nat.le_refl _)
  · rename_i h
    have hnot : ¬ (b.toNat < a.toNat) := fun hl => h (UInt64.lt_iff_toNat_lt.mpr hl)
    exact UInt64.le_iff_toNat_le.mpr (by omega)

-- Concrete ground-truth checks (rate=100/s, burst=99 -> 100 instantaneous events).
#guard new_gcra_rule 100 99 == .ok {
  emission_ns := 10000000,
  tau_ns := 990000000,
  max_burst := 99,
  limit_window_ns := 1000000000
}
#guard new_gcra_rule 0 5 == .ok {
  emission_ns := 1000000000,
  tau_ns := 5000000000,
  max_burst := 5,
  limit_window_ns := 6000000000
}
#guard gcra_clamp_drift 10000000000 100 10 500 == 500
#guard (gcra_eval { emission_ns := 10, tau_ns := 0, max_burst := 0, limit_window_ns := 5 }
  0xFFFFFFFFFFFFFFFF 1 0xFFFFFFFFFFFFFFFD 0).map Prod.fst
  == .ok { allowed := false, remaining_burst := 0, retry_after_ns := 5, reset_after_ns := 5,
           tat_ns := 0xFFFFFFFFFFFFFFFF, insufficient_capacity := true }

-- Defense(gcra-floor-clamp): when backward clock drift clamps tat_old, result never drops below floor_tat.
theorem gcra_clamp_drift_preserves_floor (tat_old now_ns limit_window floor_tat : UInt64)
    (h : floor_tat ≤ tat_old) :
    floor_tat ≤ gcra_clamp_drift tat_old now_ns limit_window floor_tat := by
  unfold gcra_clamp_drift
  simp only [ct_max_u64_spec, Id.run, pure, Pure.pure]
  by_cases hcond : (!(tat_old > if floor_tat < add_sat_u64 now_ns (add_sat_u64 limit_window GCRA_MAX_CLOCK_DRIFT_NS)
      then add_sat_u64 now_ns (add_sat_u64 limit_window GCRA_MAX_CLOCK_DRIFT_NS) else floor_tat)) = true
  · rw [if_pos hcond]; exact h
  · rw [if_neg hcond]
    by_cases hlt : floor_tat < add_sat_u64 now_ns limit_window
    · rw [if_pos hlt]
      exact UInt64.le_iff_toNat_le.mpr (Nat.le_of_lt (UInt64.lt_iff_toNat_lt.mp hlt))
    · rw [if_neg hlt]
      exact UInt64.le_iff_toNat_le.mpr (Nat.le_refl _)

-- gcra_clamp_drift never increases tat_old.
theorem gcra_clamp_drift_le_tat_old (tat_old now_ns limit_window floor_tat : UInt64) :
    gcra_clamp_drift tat_old now_ns limit_window floor_tat ≤ tat_old := by
  unfold gcra_clamp_drift
  simp only [ct_max_u64_spec, Id.run, pure, Pure.pure]
  by_cases hcond : (!(tat_old > if floor_tat < add_sat_u64 now_ns (add_sat_u64 limit_window GCRA_MAX_CLOCK_DRIFT_NS)
      then add_sat_u64 now_ns (add_sat_u64 limit_window GCRA_MAX_CLOCK_DRIFT_NS) else floor_tat)) = true
  · rw [if_pos hcond]; exact UInt64.le_iff_toNat_le.mpr (Nat.le_refl _)
  · rw [if_neg hcond]
    have hgt : (if floor_tat < add_sat_u64 now_ns (add_sat_u64 limit_window GCRA_MAX_CLOCK_DRIFT_NS)
        then add_sat_u64 now_ns (add_sat_u64 limit_window GCRA_MAX_CLOCK_DRIFT_NS) else floor_tat) < tat_old := by
      apply Classical.byContradiction; intro hnl
      exact hcond (by simp [hnl])
    have hdt : (add_sat_u64 now_ns limit_window).toNat ≤
        (add_sat_u64 now_ns (add_sat_u64 limit_window GCRA_MAX_CLOCK_DRIFT_NS)).toNat := by
      rw [add_sat_u64_toNat, add_sat_u64_toNat, add_sat_u64_toNat]
      simp only [Nat.min_def]
      repeat' split
      all_goals omega
    have hmax := UInt64.lt_iff_toNat_lt.mp hgt
    apply UInt64.le_iff_toNat_le.mpr
    by_cases hlt : floor_tat < add_sat_u64 now_ns limit_window
    · rw [if_pos hlt]
      by_cases hlt2 : floor_tat < add_sat_u64 now_ns (add_sat_u64 limit_window GCRA_MAX_CLOCK_DRIFT_NS)
      · rw [if_pos hlt2] at hmax; omega
      · rw [if_neg hlt2] at hmax
        have : ¬ (floor_tat.toNat < (add_sat_u64 now_ns (add_sat_u64 limit_window GCRA_MAX_CLOCK_DRIFT_NS)).toNat) :=
          fun hx => hlt2 (UInt64.lt_iff_toNat_lt.mpr hx)
        have := UInt64.lt_iff_toNat_lt.mp hlt; omega
    · rw [if_neg hlt]
      by_cases hlt2 : floor_tat < add_sat_u64 now_ns (add_sat_u64 limit_window GCRA_MAX_CLOCK_DRIFT_NS)
      · rw [if_pos hlt2] at hmax; have := UInt64.lt_iff_toNat_lt.mp hlt2; omega
      · rw [if_neg hlt2] at hmax; omega

-- new_gcra_rule never aborts and always produces emission_ns >= 1.
theorem new_gcra_rule_total (rate_per_sec burst_capacity : UInt64) :
    ∃ r, new_gcra_rule rate_per_sec burst_capacity = .ok r ∧
      1 ≤ r.emission_ns.toNat ∧
      r.max_burst = burst_capacity ∧
      r.limit_window_ns.toNat = Nat.min (r.tau_ns.toNat + r.emission_ns.toNat) (2 ^ 64 - 1) := by
  have hr : 0 < (Hiss.max rate_per_sec 1).toNat := by
    have h1 := UInt64.le_iff_toNat_le.mp (hiss_max_ge_right rate_per_sec 1)
    rw [show (1 : UInt64).toNat = 1 by decide] at h1
    omega
  have hdiv := hiss_div_u64_pos GCRA_NS_PER_SEC (Hiss.max rate_per_sec 1) hr
  let t_ns := Hiss.max (UInt64.ofNat (GCRA_NS_PER_SEC.toNat / (Hiss.max rate_per_sec 1).toNat)) 1
  let tau_ns := mul_sat_u64 t_ns burst_capacity
  let win_ns := add_sat_u64 tau_ns t_ns
  refine ⟨{ emission_ns := t_ns, tau_ns := tau_ns, max_burst := burst_capacity, limit_window_ns := win_ns },
    ?_, ?_, rfl, add_sat_u64_toNat tau_ns t_ns⟩
  · simp [new_gcra_rule, hdiv, t_ns, tau_ns, win_ns, bind, Except.bind, pure, Except.pure]
  · exact UInt64.le_iff_toNat_le.mp (hiss_max_ge_right _ 1)

-- gcra_remaining_burst never aborts and is always bounded by rule.max_burst.
theorem gcra_remaining_burst_le_max (rule : GcraRule) (tat_new now_ns : UInt64) :
    ∃ rem, gcra_remaining_burst rule tat_new now_ns = .ok rem ∧ rem ≤ rule.max_burst := by
  unfold gcra_remaining_burst
  have ht : 0 < (Hiss.max rule.emission_ns 1).toNat := by
    have h1 := UInt64.le_iff_toNat_le.mp (hiss_max_ge_right rule.emission_ns 1)
    rw [show (1 : UInt64).toNat = 1 by decide] at h1
    omega
  by_cases h1 : (!(tat_new > add_sat_u64 now_ns (Hiss.max rule.emission_ns 1))) = true
  · exact ⟨rule.max_burst, by simp [h1, pure, Except.pure], UInt64.le_iff_toNat_le.mpr (Nat.le_refl _)⟩
  · simp only [h1, Bool.false_eq_true, ↓reduceIte]
    by_cases h2 : (!(rule.tau_ns > sub_sat_u64 tat_new (add_sat_u64 now_ns (Hiss.max rule.emission_ns 1)))) = true
    · exact ⟨0, by simp [h2, pure, Except.pure], UInt64.le_iff_toNat_le.mpr (Nat.zero_le _)⟩
    · simp only [h2, Bool.false_eq_true, ↓reduceIte]
      have hdiv := hiss_div_u64_pos
        (rule.tau_ns - sub_sat_u64 tat_new (add_sat_u64 now_ns (Hiss.max rule.emission_ns 1)))
        (Hiss.max rule.emission_ns 1) ht
      refine ⟨Hiss.min (UInt64.ofNat ((rule.tau_ns - sub_sat_u64 tat_new (add_sat_u64 now_ns (Hiss.max rule.emission_ns 1))).toNat /
          (Hiss.max rule.emission_ns 1).toNat)) rule.max_burst,
        by simp [hdiv, bind, Except.bind, pure, Except.pure],
        hiss_min_le_right _ rule.max_burst⟩

-- Defense(gcra-sat-bypass): zero-cost requests are always rejected without modifying tat_ns.
theorem gcra_eval_zero_cost (rule : GcraRule) (tat_ns now_ns floor_tat : UInt64) :
    gcra_eval rule tat_ns 0 now_ns floor_tat =
      .ok ({ allowed := false, remaining_burst := 0, retry_after_ns := 0,
             reset_after_ns := 0, tat_ns := tat_ns, insufficient_capacity := false }, tat_ns) := by
  unfold gcra_eval
  have h0f : decide ((0 : UInt64) > 0) = false := by decide
  have hnot_gt0 : ∀ x : UInt64, decide ((0 : UInt64) > x) = false := fun x =>
    decide_eq_false (fun h => Nat.not_lt_zero x.toNat (UInt64.lt_iff_toNat_lt.mp h))
  have hmul0 : mul_sat_u64 0 rule.emission_ns = 0 := by
    simp only [mul_sat_u64, Gen.Gcra.mul_wide_u64, Hiss.mulhi_u64, ct_is_zero_u64, sat_mask_u64,
      shr_u64_63, Id.run, pure, Pure.pure, UInt64.zero_mul, UInt64.toNat_zero, Nat.zero_mul,
      Nat.zero_div]
    decide
  simp only [h0f, hmul0, hnot_gt0, Bool.false_and, Bool.false_or, Bool.not_false, ↓reduceIte,
    beq_self_eq_true, pure, Except.pure]

-- Defense(gcra-sat-bypass): when valid cost is evaluated, admission holds iff exact Nat owed <= headroom.
-- Saturation at U64_MAX cannot collapse t_allow to 0 and fail open.
theorem gcra_eval_allowed_iff_exact (rule : GcraRule) (tat_ns cost now_ns floor_tat : UInt64)
    (hcost : (((cost > 0) && (cost <= add_sat_u64 rule.max_burst 1)) &&
              (mul_sat_u64 cost rule.emission_ns <= rule.limit_window_ns)) = true) :
    let tat_old := gcra_clamp_drift tat_ns now_ns rule.limit_window_ns floor_tat
    let tat_base := Nat.max now_ns.toNat tat_old.toNat
    let delta := (mul_sat_u64 cost rule.emission_ns).toNat
    ∃ dec next_tat, gcra_eval rule tat_ns cost now_ns floor_tat = .ok (dec, next_tat) ∧
      (dec.allowed = true ↔ (tat_base - now_ns.toNat) + delta ≤ rule.limit_window_ns.toNat) := by
  intro tat_old tat_base delta
  unfold gcra_eval
  have hnot : (!(((cost > 0) && (cost <= add_sat_u64 rule.max_burst 1)) &&
      (mul_sat_u64 cost rule.emission_ns <= rule.limit_window_ns))) = false := by simp [hcost]
  simp only [hnot, Bool.false_eq_true, ↓reduceIte]
  have htb : (ct_max_u64 now_ns tat_old).toNat = tat_base := by
    simp only [ct_max_u64_spec, tat_base, Nat.max_def]
    split
    · rename_i hlt; have := UInt64.lt_iff_toNat_lt.mp hlt; split <;> omega
    · rename_i hge
      have hnotlt : ¬ (tat_old.toNat < now_ns.toNat) := fun hl => hge (UInt64.lt_iff_toNat_lt.mpr hl)
      split <;> omega
  have hdelta_le : delta ≤ rule.limit_window_ns.toNat :=
    UInt64.le_iff_toNat_le.mp (of_decide_eq_true ((Bool.and_eq_true _ _).mp hcost).2)
  have howed : (sub_sat_u64 (ct_max_u64 now_ns tat_old) now_ns).toNat = tat_base - now_ns.toNat := by
    rw [sub_sat_u64_toNat, htb]
  have hhead : (sub_sat_u64 rule.limit_window_ns (mul_sat_u64 cost rule.emission_ns)).toNat =
      rule.limit_window_ns.toNat - delta := by
    rw [sub_sat_u64_toNat]
  have hiff : (sub_sat_u64 (ct_max_u64 now_ns tat_old) now_ns ≤
      sub_sat_u64 rule.limit_window_ns (mul_sat_u64 cost rule.emission_ns)) ↔
      (tat_base - now_ns.toNat) + delta ≤ rule.limit_window_ns.toNat := by
    rw [UInt64.le_iff_toNat_le, howed, hhead]
    omega
  by_cases hallow : (sub_sat_u64 (ct_max_u64 now_ns tat_old) now_ns ≤
      sub_sat_u64 rule.limit_window_ns (mul_sat_u64 cost rule.emission_ns))
  · have hok := hiff.mp hallow
    obtain ⟨rem, hrem, _⟩ := gcra_remaining_burst_le_max rule
      (add_sat_u64 (ct_max_u64 now_ns tat_old) (mul_sat_u64 cost rule.emission_ns)) now_ns
    have hf : (!(decide (sub_sat_u64 (ct_max_u64 now_ns tat_old) now_ns ≤
      sub_sat_u64 rule.limit_window_ns (mul_sat_u64 cost rule.emission_ns)))) = false := by
      simp [hallow]
    rw [if_neg (by rw [hf]; exact Bool.false_ne_true)]
    simp only [bind, Except.bind, pure, Except.pure]
    split
    · rename_i e he
      exact absurd (hrem.symm.trans he) (by rintro ⟨⟩)
    · rename_i rem' _
      exact ⟨_, _, rfl, ⟨fun _ => hok, fun _ => rfl⟩⟩
  · have hdeny : ¬ ((tat_base - now_ns.toNat) + delta ≤ rule.limit_window_ns.toNat) :=
      mt hiff.mpr hallow
    have ht : (!(decide (sub_sat_u64 (ct_max_u64 now_ns tat_old) now_ns ≤
      sub_sat_u64 rule.limit_window_ns (mul_sat_u64 cost rule.emission_ns)))) = true := by
      simp [hallow]
    rw [if_pos ht]
    simp only [pure, Except.pure]
    exact ⟨_, _, rfl, ⟨fun hf => absurd hf Bool.false_ne_true, fun hd => absurd hd hdeny⟩⟩

-- Concrete U64_MAX saturation check: owed = 6, delta = 10, limit_window = 10 => MUST DENY.
theorem gcra_eval_u64_max_no_fail_open :
    (gcra_eval { emission_ns := 10, tau_ns := 0, max_burst := 0, limit_window_ns := 10 }
      0xFFFFFFFFFFFFFFFF 1 0xFFFFFFFFFFFFFFF9 0).map (fun p => p.1.allowed) = .ok false := by
  decide

-- gcra_peek agrees identically with the decision returned by gcra_eval.
theorem gcra_peek_eq_eval (rule : GcraRule) (tat_ns cost now_ns floor_tat : UInt64) :
    gcra_peek rule tat_ns cost now_ns floor_tat =
      (gcra_eval rule tat_ns cost now_ns floor_tat).map Prod.fst := by
  unfold gcra_peek
  cases gcra_eval rule tat_ns cost now_ns floor_tat <;> rfl

-- gcra_penalize monotonically preserves floor_tat and pins it >= new tat_ns when penalty_ns > 0.
theorem gcra_penalize_floor_monotone (rule : GcraRule) (tat_ns penalty_ns now_ns floor_tat : UInt64) :
    floor_tat ≤ (gcra_penalize rule tat_ns penalty_ns now_ns floor_tat).2 ∧
    (0 < penalty_ns.toNat →
      (gcra_penalize rule tat_ns penalty_ns now_ns floor_tat).1 ≤
      (gcra_penalize rule tat_ns penalty_ns now_ns floor_tat).2) := by
  unfold gcra_penalize
  simp only [ct_max_u64_spec, Id.run, pure, Pure.pure]
  let tat_old := gcra_clamp_drift tat_ns now_ns rule.limit_window_ns floor_tat
  let tat_base := if tat_old < now_ns then now_ns else tat_old
  let new_tat := add_sat_u64 tat_base penalty_ns
  constructor
  · by_cases h0 : (!(decide ((0 : UInt64) < penalty_ns))) = true
    · rw [if_pos h0]; exact UInt64.le_iff_toNat_le.mpr (Nat.le_refl _)
    · rw [if_neg h0]
      change floor_tat ≤ if new_tat < floor_tat then floor_tat else new_tat
      by_cases hfl : new_tat < floor_tat
      · rw [if_pos hfl]; exact UInt64.le_iff_toNat_le.mpr (Nat.le_refl _)
      · rw [if_neg hfl]
        have hnotlt : ¬ (new_tat.toNat < floor_tat.toNat) := fun hl => hfl (UInt64.lt_iff_toNat_lt.mpr hl)
        exact UInt64.le_iff_toNat_le.mpr (by omega)
  · intro hp
    have hpos : ((0 : UInt64) < penalty_ns) := UInt64.lt_iff_toNat_lt.mpr hp
    have hnot : (!(decide ((0 : UInt64) < penalty_ns))) = false := by simp [hpos]
    rw [if_neg (by rw [hnot]; exact Bool.false_ne_true)]
    change new_tat ≤ if new_tat < floor_tat then floor_tat else new_tat
    by_cases hfl : new_tat < floor_tat
    · rw [if_pos hfl]; exact UInt64.le_iff_toNat_le.mpr (Nat.le_of_lt (UInt64.lt_iff_toNat_lt.mp hfl))
    · rw [if_neg hfl]; exact UInt64.le_iff_toNat_le.mpr (Nat.le_refl _)

end WingProofs.GcraProps

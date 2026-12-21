-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingModels.CoreGcra` (generated from core/time/gcra.goose).
-- Pure kernel proofs (zero decision-procedure tactics or extra axioms).
import WingModels.CoreGcra

namespace WingVerify.CoreGcra

open Hiss
open WingModels.CoreGcra

#guard new_gcra_rule 100 99 == .ok { emission_ns := 10000000, tau_ns := 990000000, max_burst := 99, limit_window_ns := 1000000000 }
#guard new_gcra_rule 0 5 == .ok { emission_ns := 1000000000, tau_ns := 5000000000, max_burst := 5, limit_window_ns := 6000000000 }
#guard new_gcra_rule 0xFFFFFFFFFFFFFFFF 0 == .ok { emission_ns := 1, tau_ns := 0, max_burst := 0, limit_window_ns := 1 }
#guard new_gcra_rule 1000000000 0xFFFFFFFFFFFFFFFF == .ok { emission_ns := 1, tau_ns := 0xFFFFFFFFFFFFFFFF, max_burst := 0xFFFFFFFFFFFFFFFF, limit_window_ns := 0xFFFFFFFFFFFFFFFF }
#guard gcra_remaining_burst { emission_ns := 10, tau_ns := 30, max_burst := 3, limit_window_ns := 40 } 0 0 == .ok 3
#guard gcra_remaining_burst { emission_ns := 10, tau_ns := 30, max_burst := 3, limit_window_ns := 40 } 25 0 == .ok 1
#guard gcra_remaining_burst { emission_ns := 10, tau_ns := 30, max_burst := 3, limit_window_ns := 40 } 45 0 == .ok 0
#guard gcra_remaining_burst { emission_ns := 0, tau_ns := 10, max_burst := 5, limit_window_ns := 10 } 100 0 == .ok 0

private theorem hc63_64 : UInt64.ofNat (63 % 64) = 63 := rfl

private theorem bv_and_one_idem {w : Nat} (x : BitVec w) : (x &&& 1) &&& 1 = x &&& 1 := by
  apply BitVec.eq_of_getLsbD_eq; intro i _
  simp only [BitVec.getLsbD_and]
  cases ((1 : BitVec w).getLsbD i) <;> simp

private theorem bv_top_bit_eq {w : Nat} (hw : 0 < w) (x : BitVec w) :
    (x >>> (w - 1)) &&& 1 = if x.msb then 1 else 0 := by
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  rw [BitVec.getLsbD_and, BitVec.getLsbD_ushiftRight]
  cases i with
  | zero =>
    have h1 : (1 : BitVec w).getLsbD 0 = true := by
      rw [show (1 : BitVec w) = BitVec.ofNat w 1 from rfl, BitVec.getLsbD_ofNat]
      simp [Nat.testBit_zero]; exact hw
    have hms : x.getLsbD (w - 1) = x.msb := (BitVec.msb_eq_getLsbD_last x).symm
    rw [show w - 1 + 0 = w - 1 by omega, h1, hms]
    cases x.msb <;> simp [hw]
  | succ k =>
    have h1 : (1 : BitVec w).getLsbD (k + 1) = false := by
      rw [show (1 : BitVec w) = BitVec.ofNat w 1 from rfl, BitVec.getLsbD_ofNat]
      simp [Nat.testBit_succ]
    rw [h1]
    cases x.msb <;> simp [hw]

private theorem bv_ct_lt_eq {w : Nat} (hw : 0 < w) (a b : BitVec w) :
    ((((~~~a) &&& b) ||| (((~~~a) ^^^ b) &&& (a - b))) >>> (w - 1)) &&& 1 =
      if a < b then 1 else 0 := by
  rw [bv_top_bit_eq hw]
  have hms : (((~~~a) &&& b) ||| (((~~~a) ^^^ b) &&& (a - b))).msb = decide (a.toNat < b.toNat) := by
    have ha : a.toNat < 2 ^ w := a.isLt
    have hb : b.toNat < 2 ^ w := b.isLt
    have hp : 2 ^ w = 2 * 2 ^ (w - 1) := by
      calc 2 ^ w = 2 ^ ((w - 1) + 1) := by congr 1; omega
        _ = 2 * 2 ^ (w - 1) := Nat.pow_succ' ..
    have ha' : a.toNat < 2 * 2 ^ (w - 1) := by omega
    have hb' : b.toNat < 2 * 2 ^ (w - 1) := by omega
    have hmsb_def : ∀ z : BitVec w, z.msb = decide (z.toNat ≥ 2 ^ (w - 1)) := fun z => by
      rw [BitVec.msb_eq_decide]
    simp only [BitVec.msb_or, BitVec.msb_and, BitVec.msb_xor, BitVec.msb_not]
    simp only [hmsb_def]
    have hsub : (a - b).toNat = (2 ^ w - b.toNat + a.toNat) % 2 ^ w := rfl
    have hd : (a - b).toNat =
        if a.toNat < b.toNat then 2 ^ w + a.toNat - b.toNat else a.toNat - b.toNat := by
      rw [hsub]
      split
      · rw [Nat.mod_eq_of_lt (by omega)]; omega
      · rw [show 2 ^ w - b.toNat + a.toNat = (a.toNat - b.toNat) + 2 ^ w by omega,
          Nat.add_mod_right, Nat.mod_eq_of_lt (by omega)]
    by_cases h1 : a.toNat ≥ 2 ^ (w - 1) <;> by_cases h2 : b.toNat ≥ 2 ^ (w - 1)
    · by_cases hlt : a.toNat < b.toNat
      · rw [ite_eq_left hlt] at hd; simp [h1, h2, hlt]; rw [← hsub, hd]; omega
      · rw [ite_eq_right hlt] at hd; simp [h1, h2, hlt]; omega
    · have hlt : ¬(a.toNat < b.toNat) := by omega
      rw [ite_eq_right hlt] at hd; simp [h1, h2, hlt]
    · have hlt : a.toNat < b.toNat := by omega
      simp [h1, h2, hlt]; exact Or.inl hw
    · by_cases hlt : a.toNat < b.toNat
      · rw [ite_eq_left hlt] at hd; simp [h1, h2, hlt]; exact ⟨hw, by rw [← hsub, hd]; omega⟩
      · rw [ite_eq_right hlt] at hd; simp [h1, h2, hlt]; omega
  rw [hms]
  by_cases hlt : a < b
  · have : a.toNat < b.toNat := hlt
    simp [hlt, this]
  · have : ¬(a.toNat < b.toNat) := hlt
    simp [hlt, this]

private theorem ct_is_zero_u64_spec (x : UInt64) :
    ct_is_zero_u64 x = if x = 0 then 1 else 0 := by
  unfold ct_is_zero_u64
  dsimp only [Id.run, pure, Pure.pure]
  apply UInt64.eq_of_toBitVec_eq
  simp only [shr_u64_nat_eq, hc63_64, UInt64.toBitVec_xor, UInt64.toBitVec_and,
    UInt64.toBitVec_shiftRight, UInt64.toBitVec_or, UInt64.toBitVec_sub]
  rw [show (63 : UInt64).toBitVec = 63#64 from rfl, BitVec.ushiftRight_eq',
    show (63#64 % 64).toNat = 63 from by decide,
    show (0 : UInt64).toBitVec = 0 from rfl, show (1 : UInt64).toBitVec = 1 from rfl,
    show (63 : Nat) = 64 - 1 from rfl, bv_top_bit_eq (w := 64) (by omega)]
  by_cases hx : x = 0
  · subst hx; decide
  · have hx_pos : 0 < x.toBitVec.toNat :=
      Nat.pos_of_ne_zero (fun h => hx (UInt64.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq h)))
    have hx_lt : x.toBitVec.toNat < 2 ^ 64 := x.toBitVec.isLt
    have hmsb : (x.toBitVec ||| (0 - x.toBitVec)).msb = true := by
      rw [BitVec.msb_or, BitVec.msb_eq_decide, BitVec.msb_eq_decide]
      have hneg : (0 - x.toBitVec).toNat = 2 ^ 64 - x.toBitVec.toNat := by
        change (2 ^ 64 - x.toBitVec.toNat + 0) % 2 ^ 64 = _
        rw [Nat.add_zero, Nat.mod_eq_of_lt (by omega)]
      rw [hneg]
      by_cases h1 : 2 * x.toBitVec.toNat ≥ 2 ^ 64 <;> simp <;> omega
    rw [ite_eq_left hmsb, ite_eq_right hx]
    decide

private theorem mul_wide_u64_spec (a b : UInt64) :
    (WingModels.CoreGcra.mul_wide_u64 a b).1.toNat +
      (WingModels.CoreGcra.mul_wide_u64 a b).2.toNat * 2 ^ 64 = a.toNat * b.toNat := by
  have heq : WingModels.CoreGcra.mul_wide_u64 a b = Hiss.mul_wide_u64 a b := by
    unfold WingModels.CoreGcra.mul_wide_u64 Hiss.mul_wide_u64 Hiss.mulhi_u64
    dsimp only [Id.run, pure, Pure.pure]
    apply Prod.ext
    · apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
      change (a.toNat * b.toNat) % 2 ^ 64 = (a.toNat * b.toNat) % 2 ^ 64
      rfl
    · rfl
  rw [heq]
  exact Hiss.mul_wide_u64_spec a b

private theorem mul_sat_u64_toNat (a b : UInt64) :
    (mul_sat_u64 a b).toNat = Nat.min (a.toNat * b.toNat) (2 ^ 64 - 1) := by
  unfold mul_sat_u64 sat_mask_u64
  dsimp only [Id.run, pure, Pure.pure]
  have hw := mul_wide_u64_spec a b
  have hlo_lt : (WingModels.CoreGcra.mul_wide_u64 a b).1.toNat < 2 ^ 64 :=
    (WingModels.CoreGcra.mul_wide_u64 a b).1.toBitVec.isLt
  rw [ct_is_zero_u64_spec]
  by_cases hhi : (WingModels.CoreGcra.mul_wide_u64 a b).2 = 0
  · have hhi0 : (WingModels.CoreGcra.mul_wide_u64 a b).2.toNat = 0 := congrArg UInt64.toNat hhi
    simp only [hhi, ↓reduceIte, show (1 : UInt64) ^^^ 1 = 0 from by decide,
      show (0 : UInt64) &&& 1 = 0 from by decide,
      show (0 : UInt64) - 0 = 0 from by decide, UInt64.or_zero]
    rw [hhi0] at hw
    have : a.toNat * b.toNat = (WingModels.CoreGcra.mul_wide_u64 a b).1.toNat := by omega
    rw [this]
    simp only [Nat.min_def]; split <;> omega
  · have hhip : 0 < (WingModels.CoreGcra.mul_wide_u64 a b).2.toNat :=
      Nat.pos_of_ne_zero (fun h => hhi (UInt64.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq h)))
    simp only [hhi, ↓reduceIte, show (1 : UInt64) ^^^ 0 = 1 from by decide,
      show (1 : UInt64) &&& 1 = 1 from by decide]
    have hsat : (WingModels.CoreGcra.mul_wide_u64 a b).1 ||| (0 - 1) = 0xFFFFFFFFFFFFFFFF := by
      apply UInt64.eq_of_toBitVec_eq
      rw [UInt64.toBitVec_or, show ((0 : UInt64) - 1).toBitVec = BitVec.allOnes 64 from by decide]
      exact BitVec.or_allOnes
    rw [hsat, show (0xFFFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 64 - 1 from by decide]
    have hge : 1 * 2 ^ 64 ≤ (WingModels.CoreGcra.mul_wide_u64 a b).2.toNat * 2 ^ 64 :=
      Nat.mul_le_mul_right _ hhip
    simp only [Nat.min_def]; split <;> omega

private theorem add_sat_u64_toNat (a b : UInt64) :
    (add_sat_u64 a b).toNat = Nat.min (a.toNat + b.toNat) (2 ^ 64 - 1) := by
  unfold add_sat_u64 sat_mask_u64 ct_lt_u64
  dsimp only [Id.run, pure, Pure.pure]
  have hsum_bv :
      (((~~~(a + b)) &&& a ||| ((~~~(a + b)) ^^^ a) &&& (a + b - a)) >>> (63 : UInt64) &&& 1).toBitVec =
        if (a + b).toBitVec < a.toBitVec then 1 else 0 := by
    simp only [UInt64.toBitVec_and, UInt64.toBitVec_shiftRight, UInt64.toBitVec_or,
      UInt64.toBitVec_not, UInt64.toBitVec_xor, UInt64.toBitVec_sub, UInt64.toBitVec_add]
    rw [show (63 : UInt64).toBitVec = 63#64 from rfl, BitVec.ushiftRight_eq',
      show (63#64 % 64).toNat = 63 from by decide,
      show (1 : UInt64).toBitVec = 1 from rfl,
      show (63 : Nat) = 64 - 1 from rfl]
    exact bv_ct_lt_eq (w := 64) (by omega) (a.toBitVec + b.toBitVec) a.toBitVec
  have hsum_eq :
      Hiss.shr ((~~~(a + b)) &&& a ||| ((~~~(a + b)) ^^^ a) &&& (a + b - a)) 63 &&& 1 =
        if (a + b).toBitVec < a.toBitVec then 1 else 0 := by
    rw [shr_u64_nat_eq, hc63_64]
    apply UInt64.eq_of_toBitVec_eq
    rw [hsum_bv]
    split <;> rfl
  rw [hsum_eq]
  have ha : a.toNat < 2 ^ 64 := a.toBitVec.isLt
  have hb : b.toNat < 2 ^ 64 := b.toBitVec.isLt
  have hadd : (a + b).toNat = (a.toNat + b.toNat) % 2 ^ 64 := UInt64.toNat_add a b
  by_cases hlt : (a + b).toBitVec < a.toBitVec
  · have hlt' : (a + b).toNat < a.toNat := hlt
    have hov : a.toNat + b.toNat ≥ 2 ^ 64 := by
      rcases Nat.lt_or_ge (a.toNat + b.toNat) (2 ^ 64) with hno | hge
      · rw [Nat.mod_eq_of_lt hno] at hadd; omega
      · exact hge
    simp only [hlt, ↓reduceIte, show (1 : UInt64) &&& 1 = 1 from by decide]
    have hsat : (a + b) ||| (0 - 1) = 0xFFFFFFFFFFFFFFFF := by
      apply UInt64.eq_of_toBitVec_eq
      rw [UInt64.toBitVec_or, show ((0 : UInt64) - 1).toBitVec = BitVec.allOnes 64 from by decide]
      exact BitVec.or_allOnes
    rw [hsat, show (0xFFFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 64 - 1 from by decide]
    simp only [Nat.min_def]; split <;> omega
  · have hge : a.toNat ≤ (a + b).toNat := by
      change ¬((a + b).toNat < a.toNat) at hlt; omega
    have hno : a.toNat + b.toNat < 2 ^ 64 := by
      rcases Nat.lt_or_ge (a.toNat + b.toNat) (2 ^ 64) with hok | hov
      · exact hok
      · rw [show a.toNat + b.toNat = (a.toNat + b.toNat - 2 ^ 64) + 2 ^ 64 by omega,
          Nat.add_mod_right, Nat.mod_eq_of_lt (by omega)] at hadd
        omega
    simp only [hlt, ↓reduceIte, show (0 : UInt64) &&& 1 = 0 from by decide,
      show (0 : UInt64) - 0 = 0 from by decide, UInt64.or_zero]
    rw [hadd, Nat.mod_eq_of_lt hno]
    simp only [Nat.min_def]; split <;> omega

private theorem sub_sat_u64_toNat (a b : UInt64) :
    (sub_sat_u64 a b).toNat = a.toNat - b.toNat := by
  unfold sub_sat_u64 sat_mask_u64 ct_lt_u64
  dsimp only [Id.run, pure, Pure.pure]
  have hlt_eq :
      Hiss.shr ((~~~a) &&& b ||| ((~~~a) ^^^ b) &&& (a - b)) 63 &&& 1 =
        if a.toBitVec < b.toBitVec then 1 else 0 := by
    rw [shr_u64_nat_eq, hc63_64]
    apply UInt64.eq_of_toBitVec_eq
    simp only [UInt64.toBitVec_and, UInt64.toBitVec_shiftRight, UInt64.toBitVec_or,
      UInt64.toBitVec_not, UInt64.toBitVec_xor, UInt64.toBitVec_sub]
    rw [show (63 : UInt64).toBitVec = 63#64 from rfl, BitVec.ushiftRight_eq',
      show (63#64 % 64).toNat = 63 from by decide,
      show (1 : UInt64).toBitVec = 1 from rfl,
      show (63 : Nat) = 64 - 1 from rfl,
      bv_ct_lt_eq (w := 64) (by omega) a.toBitVec b.toBitVec]
    split <;> rfl
  rw [hlt_eq]
  by_cases hlt : a.toBitVec < b.toBitVec
  · have hlt' : a.toNat < b.toNat := hlt
    simp only [hlt, ↓reduceIte, show (1 : UInt64) &&& 1 = 1 from by decide]
    have hz : (a - b) &&& ~~~((0 : UInt64) - 1) = 0 := by
      apply UInt64.eq_of_toBitVec_eq
      rw [UInt64.toBitVec_and, UInt64.toBitVec_not,
        show ((0 : UInt64) - 1).toBitVec = BitVec.allOnes 64 from by decide,
        BitVec.not_allOnes, BitVec.and_zero]
      rfl
    rw [hz]; change 0 = a.toNat - b.toNat; omega
  · have hle : b.toNat ≤ a.toNat := by
      change ¬(a.toNat < b.toNat) at hlt; omega
    simp only [hlt, ↓reduceIte, show (0 : UInt64) &&& 1 = 0 from by decide,
      show (0 : UInt64) - 0 = 0 from by decide]
    have hfull : (a - b) &&& ~~~(0 : UInt64) = a - b := by
      apply UInt64.eq_of_toBitVec_eq
      rw [UInt64.toBitVec_and, UInt64.toBitVec_not, show (0 : UInt64).toBitVec = 0#64 from rfl,
        BitVec.not_zero, BitVec.and_allOnes]
    rw [hfull]
    have ha : a.toNat < 2 ^ 64 := a.toBitVec.isLt
    change (2 ^ 64 - b.toNat + a.toNat) % 2 ^ 64 = a.toNat - b.toNat
    rw [show 2 ^ 64 - b.toNat + a.toNat = (a.toNat - b.toNat) + 2 ^ 64 by omega,
      Nat.add_mod_right, Nat.mod_eq_of_lt (by omega)]

private theorem max_u64_toNat (a b : UInt64) : (Hiss.max a b).toNat = Nat.max a.toNat b.toNat := by
  unfold Hiss.max
  by_cases h : a < b
  · have h' : a.toNat < b.toNat := UInt64.lt_iff_toNat_lt.mp h
    rw [ite_eq_left h]; exact (Nat.max_eq_right (Nat.le_of_lt h')).symm
  · have h' : ¬(a.toNat < b.toNat) := fun hl => h (UInt64.lt_iff_toNat_lt.mpr hl)
    rw [ite_eq_right h]; exact (Nat.max_eq_left (Nat.le_of_not_lt h')).symm

private theorem min_u64_toNat (a b : UInt64) : (Hiss.min a b).toNat = Nat.min a.toNat b.toNat := by
  unfold Hiss.min
  by_cases h : b < a
  · have h' : b.toNat < a.toNat := UInt64.lt_iff_toNat_lt.mp h
    rw [ite_eq_left h]; exact (Nat.min_eq_right (Nat.le_of_lt h')).symm
  · have h' : ¬(b.toNat < a.toNat) := fun hl => h (UInt64.lt_iff_toNat_lt.mpr hl)
    rw [ite_eq_right h]; exact (Nat.min_eq_left (Nat.le_of_not_lt h')).symm

private theorem div_u64_ok (n d : UInt64) (hd : 1 ≤ d.toNat) :
    Hiss.div n d = .ok (UInt64.ofNat (n.toNat / d.toNat)) := by
  have hne : ((d.toNat : Int) == 0) = false := by
    apply beq_false_of_ne; omega
  unfold Hiss.div
  simp only [goose_int_toInt_u64, hne, show GooseInt.signed UInt64 = false from rfl,
    Bool.false_and, Bool.false_eq_true, ↓reduceIte]
  congr 1

theorem new_gcra_rule_spec (rate_per_sec burst_capacity : UInt64) :
    let r := Hiss.max rate_per_sec 1
    let t_ns := Hiss.max (UInt64.ofNat (GCRA_NS_PER_SEC.toNat / r.toNat)) 1
    let tau_ns := mul_sat_u64 t_ns burst_capacity
    let win_ns := add_sat_u64 tau_ns t_ns
    new_gcra_rule rate_per_sec burst_capacity =
      .ok { emission_ns := t_ns, tau_ns := tau_ns, max_burst := burst_capacity, limit_window_ns := win_ns } := by
  have hr : 1 ≤ (Hiss.max rate_per_sec 1).toNat := by
    rw [max_u64_toNat, show (1 : UInt64).toNat = 1 from rfl]; exact Nat.le_max_right _ _
  unfold new_gcra_rule
  have hdiv := div_u64_ok GCRA_NS_PER_SEC (Hiss.max rate_per_sec 1) hr
  simp only [hdiv, bind, Except.bind, pure, Except.pure]

theorem new_gcra_rule_total (rate_per_sec burst_capacity : UInt64) :
    ∃ rule, new_gcra_rule rate_per_sec burst_capacity = .ok rule :=
  ⟨_, new_gcra_rule_spec rate_per_sec burst_capacity⟩

theorem new_gcra_rule_invariants (rate_per_sec burst_capacity : UInt64) :
    ∃ rule, new_gcra_rule rate_per_sec burst_capacity = .ok rule ∧
      1 ≤ rule.emission_ns.toNat ∧
      rule.max_burst = burst_capacity ∧
      rule.tau_ns.toNat = Nat.min (rule.emission_ns.toNat * burst_capacity.toNat) (2 ^ 64 - 1) ∧
      rule.limit_window_ns.toNat = Nat.min (rule.tau_ns.toNat + rule.emission_ns.toNat) (2 ^ 64 - 1) ∧
      rule.tau_ns ≤ rule.limit_window_ns ∧
      rule.emission_ns ≤ rule.limit_window_ns ∧
      1 ≤ rule.limit_window_ns.toNat := by
  refine ⟨_, new_gcra_rule_spec rate_per_sec burst_capacity, ?_, rfl, ?_, ?_, ?_, ?_, ?_⟩
  · rw [max_u64_toNat, show (1 : UInt64).toNat = 1 from rfl]; exact Nat.le_max_right _ _
  · exact mul_sat_u64_toNat _ _
  · exact add_sat_u64_toNat _ _
  · apply UInt64.le_iff_toNat_le.mpr
    rw [add_sat_u64_toNat]
    let t_ns := Hiss.max (UInt64.ofNat (GCRA_NS_PER_SEC.toNat / (Hiss.max rate_per_sec 1).toNat)) 1
    let tau := mul_sat_u64 t_ns burst_capacity
    have ht : tau.toNat < 2 ^ 64 := tau.toBitVec.isLt
    exact Nat.le_min.mpr ⟨Nat.le_add_right _ _, Nat.le_sub_one_of_lt ht⟩
  · apply UInt64.le_iff_toNat_le.mpr
    rw [add_sat_u64_toNat]
    have he : (Hiss.max (UInt64.ofNat (GCRA_NS_PER_SEC.toNat / (Hiss.max rate_per_sec 1).toNat)) 1).toNat < 2 ^ 64 :=
      (Hiss.max (UInt64.ofNat (GCRA_NS_PER_SEC.toNat / (Hiss.max rate_per_sec 1).toNat)) 1).toBitVec.isLt
    exact Nat.le_min.mpr ⟨Nat.le_add_left _ _, Nat.le_sub_one_of_lt he⟩
  · rw [add_sat_u64_toNat, max_u64_toNat, show (1 : UInt64).toNat = 1 from rfl]
    have hge1 : 1 ≤ (Hiss.max (UInt64.ofNat (GCRA_NS_PER_SEC.toNat / (Hiss.max rate_per_sec 1).toNat)) 1).toNat := by
      rw [max_u64_toNat, show (1 : UInt64).toNat = 1 from rfl]; exact Nat.le_max_right _ _
    rw [max_u64_toNat rate_per_sec 1, show (1 : UInt64).toNat = 1 from rfl] at hge1
    exact Nat.le_min.mpr ⟨by change _ ≤ _ + _; omega, by decide⟩

theorem new_gcra_rule_zero_rate_eq_one (burst_capacity : UInt64) :
    new_gcra_rule 0 burst_capacity = new_gcra_rule 1 burst_capacity := by
  rw [new_gcra_rule_spec, new_gcra_rule_spec]
  have hm : Hiss.max (0 : UInt64) 1 = Hiss.max 1 1 := by decide
  simp only [hm]

theorem new_gcra_rule_zero_burst (rate_per_sec : UInt64) :
    ∃ rule, new_gcra_rule rate_per_sec 0 = .ok rule ∧
      rule.tau_ns = 0 ∧ rule.limit_window_ns = rule.emission_ns := by
  obtain ⟨rule, hok, he, _, htau, hwin, _, _, _⟩ := new_gcra_rule_invariants rate_per_sec 0
  have ht0 : rule.tau_ns = 0 := by
    apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change rule.tau_ns.toNat = 0
    rw [htau, show (0 : UInt64).toNat = 0 from rfl, Nat.mul_zero]
    simp only [Nat.min_def]; split <;> omega
  have hw_eq : rule.limit_window_ns = rule.emission_ns := by
    apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change rule.limit_window_ns.toNat = rule.emission_ns.toNat
    have he_lt : rule.emission_ns.toNat < 2 ^ 64 := rule.emission_ns.toBitVec.isLt
    rw [hwin, ht0, show (0 : UInt64).toNat = 0 from rfl, Nat.zero_add]
    simp only [Nat.min_def]; split <;> omega
  exact ⟨rule, hok, ht0, hw_eq⟩

theorem gcra_remaining_burst_total_and_bound (rule : GcraRule) (tat_new now_ns : UInt64) :
    ∃ rem, gcra_remaining_burst rule tat_new now_ns = .ok rem ∧ rem ≤ rule.max_burst := by
  unfold gcra_remaining_burst
  let t_safe := Hiss.max rule.emission_ns 1
  have ht_pos : 1 ≤ t_safe.toNat := by
    change 1 ≤ (Hiss.max rule.emission_ns 1).toNat
    rw [max_u64_toNat, show (1 : UInt64).toNat = 1 from rfl]; exact Nat.le_max_right _ _
  let baseline := add_sat_u64 now_ns t_safe
  by_cases h1 : tat_new > baseline
  · have h1d : decide (tat_new > baseline) = true := decide_eq_true h1
    dsimp only
    rw [h1d]
    simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    let diff := sub_sat_u64 tat_new baseline
    by_cases h2 : rule.tau_ns > diff
    · have h2d : decide (rule.tau_ns > diff) = true := decide_eq_true h2
      rw [h2d]
      simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
      have hdiv := div_u64_ok (rule.tau_ns - diff) t_safe ht_pos
      refine ⟨Hiss.min (UInt64.ofNat ((rule.tau_ns - diff).toNat / t_safe.toNat)) rule.max_burst, ?_, ?_⟩
      · have hdiv' : div (rule.tau_ns - sub_sat_u64 tat_new (add_sat_u64 now_ns (Hiss.max rule.emission_ns 1)))
            (Hiss.max rule.emission_ns 1) =
            Except.ok (UInt64.ofNat ((rule.tau_ns - diff).toNat / t_safe.toNat)) := hdiv
        rw [hdiv']; rfl
      · apply UInt64.le_iff_toNat_le.mpr
        rw [min_u64_toNat]; exact Nat.min_le_right _ _
    · have h2d : decide (rule.tau_ns > diff) = false := decide_eq_false h2
      rw [h2d]
      simp only [Bool.not_false, ↓reduceIte, pure, Except.pure]
      exact ⟨0, rfl, UInt64.le_iff_toNat_le.mpr (Nat.zero_le _)⟩
  · dsimp only
    rw [show decide (tat_new > baseline) = false from decide_eq_false h1]
    simp only [Bool.not_false, ↓reduceIte, pure, Except.pure]
    exact ⟨rule.max_burst, rfl, UInt64.le_refl _⟩

theorem gcra_remaining_burst_zero_burst (rule : GcraRule) (tat_new now_ns : UInt64)
    (hz : rule.max_burst = 0) :
    gcra_remaining_burst rule tat_new now_ns = .ok 0 := by
  obtain ⟨rem, hok, hle⟩ := gcra_remaining_burst_total_and_bound rule tat_new now_ns
  rw [hz] at hle
  have hr0 : rem = 0 := by
    apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    have := UInt64.le_iff_toNat_le.mp hle
    change rem.toNat = 0
    have hz0 : (0 : UInt64).toNat = 0 := rfl
    omega
  rw [hok, hr0]

theorem gcra_remaining_burst_idle_full (rule : GcraRule) (tat_new now_ns : UInt64)
    (h : tat_new ≤ add_sat_u64 now_ns (Hiss.max rule.emission_ns 1)) :
    gcra_remaining_burst rule tat_new now_ns = .ok rule.max_burst := by
  unfold gcra_remaining_burst
  have hn : ¬(tat_new > add_sat_u64 now_ns (Hiss.max rule.emission_ns 1)) :=
    UInt64.not_lt.mpr h
  dsimp only
  simp only [show decide (tat_new > add_sat_u64 now_ns (Hiss.max rule.emission_ns 1)) = false from
    decide_eq_false hn, Bool.not_false, ↓reduceIte, pure, Except.pure]

theorem gcra_remaining_burst_exhausted (rule : GcraRule) (tat_new now_ns : UInt64)
    (h1 : tat_new > add_sat_u64 now_ns (Hiss.max rule.emission_ns 1))
    (h2 : sub_sat_u64 tat_new (add_sat_u64 now_ns (Hiss.max rule.emission_ns 1)) ≥ rule.tau_ns) :
    gcra_remaining_burst rule tat_new now_ns = .ok 0 := by
  unfold gcra_remaining_burst
  have hn2 : ¬(rule.tau_ns > sub_sat_u64 tat_new (add_sat_u64 now_ns (Hiss.max rule.emission_ns 1))) :=
    UInt64.not_lt.mpr h2
  dsimp only
  simp only [show decide (tat_new > add_sat_u64 now_ns (Hiss.max rule.emission_ns 1)) = true from
      decide_eq_true h1, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
    show decide (rule.tau_ns > sub_sat_u64 tat_new (add_sat_u64 now_ns (Hiss.max rule.emission_ns 1))) = false from
      decide_eq_false hn2, Bool.not_false, pure, Except.pure]

theorem gcra_remaining_burst_active_spec (rule : GcraRule) (tat_new now_ns : UInt64)
    (h1 : tat_new > add_sat_u64 now_ns (Hiss.max rule.emission_ns 1))
    (h2 : rule.tau_ns > sub_sat_u64 tat_new (add_sat_u64 now_ns (Hiss.max rule.emission_ns 1))) :
    let t_safe := Hiss.max rule.emission_ns 1
    let baseline := add_sat_u64 now_ns t_safe
    let diff := sub_sat_u64 tat_new baseline
    ∃ rem, gcra_remaining_burst rule tat_new now_ns = .ok rem ∧
      diff.toNat = tat_new.toNat - baseline.toNat ∧
      (rule.tau_ns - diff).toNat = rule.tau_ns.toNat - diff.toNat ∧
      rem.toNat = Nat.min ((rule.tau_ns.toNat - diff.toNat) / t_safe.toNat) rule.max_burst.toNat := by
  unfold gcra_remaining_burst
  let t_safe := Hiss.max rule.emission_ns 1
  let baseline := add_sat_u64 now_ns t_safe
  let diff := sub_sat_u64 tat_new baseline
  have ht_pos : 1 ≤ t_safe.toNat := by
    change 1 ≤ (Hiss.max rule.emission_ns 1).toNat
    rw [max_u64_toNat, show (1 : UInt64).toNat = 1 from rfl]; exact Nat.le_max_right _ _
  have hdiff_nat : diff.toNat = tat_new.toNat - baseline.toNat :=
    sub_sat_u64_toNat tat_new baseline
  have hsub_nat : (rule.tau_ns - diff).toNat = rule.tau_ns.toNat - diff.toNat := by
    have hlt : diff.toNat < rule.tau_ns.toNat := UInt64.lt_iff_toNat_lt.mp h2
    have htau_lt : rule.tau_ns.toNat < 2 ^ 64 := rule.tau_ns.toBitVec.isLt
    change (2 ^ 64 - diff.toNat + rule.tau_ns.toNat) % 2 ^ 64 = rule.tau_ns.toNat - diff.toNat
    rw [show 2 ^ 64 - diff.toNat + rule.tau_ns.toNat =
        (rule.tau_ns.toNat - diff.toNat) + 2 ^ 64 by omega,
      Nat.add_mod_right, Nat.mod_eq_of_lt (by omega)]
  have hdiv := div_u64_ok (rule.tau_ns - diff) t_safe ht_pos
  have hq_lt : (rule.tau_ns - diff).toNat / t_safe.toNat < 2 ^ 64 :=
    Nat.lt_of_le_of_lt (Nat.div_le_self _ _) (rule.tau_ns - diff).toBitVec.isLt
  have hq_nat : (UInt64.ofNat ((rule.tau_ns - diff).toNat / t_safe.toNat)).toNat =
      (rule.tau_ns.toNat - diff.toNat) / t_safe.toNat := by
    rw [UInt64.toNat_ofNat', Nat.mod_eq_of_lt hq_lt, hsub_nat]
  dsimp only
  simp only [show decide (tat_new > add_sat_u64 now_ns (Hiss.max rule.emission_ns 1)) = true from
      decide_eq_true h1,
    Bool.not_true, Bool.false_eq_true, ↓reduceIte,
    show decide (rule.tau_ns > sub_sat_u64 tat_new (add_sat_u64 now_ns (Hiss.max rule.emission_ns 1))) = true from
      decide_eq_true h2]
  have hdiv' : Hiss.div
      (rule.tau_ns - sub_sat_u64 tat_new (add_sat_u64 now_ns (Hiss.max rule.emission_ns 1)))
      (Hiss.max rule.emission_ns 1) =
      .ok (UInt64.ofNat ((rule.tau_ns - diff).toNat / t_safe.toNat)) := hdiv
  rw [hdiv']
  refine ⟨Hiss.min (UInt64.ofNat ((rule.tau_ns - diff).toNat / t_safe.toNat)) rule.max_burst,
    rfl, hdiff_nat, hsub_nat, ?_⟩
  rw [min_u64_toNat, hq_nat]

end WingVerify.CoreGcra

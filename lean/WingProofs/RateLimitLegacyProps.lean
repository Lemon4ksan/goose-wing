-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.RateLimitLegacy`
-- (translated from goose-wing/security/rate_limit_internal.goose).
-- Documents the `gcra-floor-clamp` bug absent from `security/rate_limit_internal.goose:24`
-- (fixed in `core/time/gcra.goose:74`).
import WingProofs.Gen.RateLimitLegacy

namespace WingProofs.RateLimitLegacyProps

open Hiss
open WingProofs.Gen.RateLimitLegacy

private theorem shr_u64_63 (x : UInt64) : Hiss.shr x 63 = x >>> 63 := by
  rw [shr_u64_nat_eq]; rfl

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

private theorem ct_lt_u64_spec (a b : UInt64) :
    ct_lt_u64 a b = if a < b then 1 else 0 := by
  apply UInt64.eq_of_toBitVec_eq
  simp only [ct_lt_u64, shr_u64_63, Id.run, pure, Pure.pure,
    UInt64.toBitVec_and, UInt64.toBitVec_shiftRight, UInt64.toBitVec_or,
    UInt64.toBitVec_not, UInt64.toBitVec_xor, UInt64.toBitVec_sub]
  rw [show (63 : UInt64).toBitVec = 63#64 from rfl, BitVec.ushiftRight_eq',
    show (63#64 % 64).toNat = 63 from by decide,
    show (1 : UInt64).toBitVec = 1 from rfl,
    show (63 : Nat) = 64 - 1 from rfl, bv_ct_lt_eq (w := 64) (by omega)]
  by_cases h : a < b
  · have hbv : a.toBitVec < b.toBitVec := UInt64.lt_iff_toBitVec_lt.mp h
    simp [h, hbv]
  · have hbv : ¬ (a.toBitVec < b.toBitVec) := fun hl => h (UInt64.lt_iff_toBitVec_lt.mpr hl)
    simp [h, hbv]

private theorem ct_mask_u64_spec (bit : UInt64) :
    ct_mask_u64 bit = if (bit &&& 1) == 1 then 0xFFFFFFFFFFFFFFFF else 0 := by
  simp only [ct_mask_u64, Id.run, pure, Pure.pure]
  have hmod : (bit &&& 1).toNat = bit.toNat % 2 := by
    rw [UInt64.toNat_and, show (1 : UInt64).toNat = 1 from rfl]
    exact Nat.and_two_pow_sub_one_eq_mod bit.toNat 1
  have hcases : (bit &&& 1) = 0 ∨ (bit &&& 1) = 1 := by
    by_cases h : bit.toNat % 2 = 0
    · left; exact UInt64.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq (by change (bit &&& 1).toNat = 0; omega))
    · right; exact UInt64.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq (by change (bit &&& 1).toNat = 1; omega))
  rcases hcases with h | h <;> rw [h] <;> decide

private theorem ct_max_u64_spec (a b : UInt64) :
    ct_max_u64 a b = if b < a then a else b := by
  simp only [ct_max_u64, ct_mask_u64_spec, ct_lt_u64_spec, ct_select_u64, Id.run, pure, Pure.pure]
  by_cases h : b < a
  · simp only [h, ↓reduceIte, show ((1 : UInt64) &&& 1 == 1) = true by decide]
    apply UInt64.eq_of_toBitVec_eq
    simp only [UInt64.toBitVec_or, UInt64.toBitVec_and, UInt64.toBitVec_not]
    rw [show (0xFFFFFFFFFFFFFFFF : UInt64).toBitVec = BitVec.allOnes 64 from by decide,
      BitVec.not_allOnes, BitVec.and_zero, BitVec.and_allOnes, BitVec.zero_or]
  · simp only [h, ↓reduceIte, show ((0 : UInt64) &&& 1 == 1) = false by decide, Bool.false_eq_true]
    apply UInt64.eq_of_toBitVec_eq
    simp only [UInt64.toBitVec_or, UInt64.toBitVec_and, UInt64.toBitVec_not]
    rw [show (0 : UInt64).toBitVec = 0#64 from rfl,
      BitVec.not_zero, BitVec.and_allOnes, BitVec.and_zero, BitVec.or_zero]

private theorem add_sat_u64_toNat (a b : UInt64) :
    (add_sat_u64 a b).toNat = Nat.min (a.toNat + b.toNat) (2 ^ 64 - 1) := by
  have h : add_sat_u64 a b = if (a + b) < a then 0xFFFFFFFFFFFFFFFF else a + b := by
    simp only [add_sat_u64, sat_mask_u64, ct_lt_u64_spec, Id.run, pure, Pure.pure]
    by_cases hlt : a + b < a
    · simp only [hlt, ↓reduceIte]
      apply UInt64.eq_of_toBitVec_eq
      rw [UInt64.toBitVec_or, show ((0 : UInt64) - ((1 : UInt64) &&& 1)).toBitVec = BitVec.allOnes 64 from by decide,
        BitVec.or_allOnes]; rfl
    · simp only [hlt, ↓reduceIte, show (0 : UInt64) - ((0 : UInt64) &&& 1) = 0 from by decide, UInt64.or_zero]
  rw [h]
  have ha : a.toNat < 2 ^ 64 := a.toBitVec.isLt
  have hb : b.toNat < 2 ^ 64 := b.toBitVec.isLt
  by_cases hov : 2 ^ 64 ≤ a.toNat + b.toNat
  · have hlt : (a + b) < a := UInt64.lt_iff_toNat_lt.mpr (by rw [UInt64.toNat_add]; omega)
    rw [ite_eq_left hlt, show (0xFFFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 64 - 1 by decide]
    simp only [Nat.min_def]; split <;> omega
  · have hge : ¬ ((a + b) < a) := fun hl => by
      have := UInt64.lt_iff_toNat_lt.mp hl; rw [UInt64.toNat_add] at this; omega
    rw [ite_eq_right hge, UInt64.toNat_add]
    simp only [Nat.min_def]; split <;> omega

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

-- Concrete security bug counterexample (gcra-floor-clamp):
-- `security/rate_limit_internal.goose:24` returns `add_sat_u64 now_ns limit_window` without
-- preserving `floor_tat`, dropping a penalized peer's floor from 500 down to 110.
theorem legacy_clamp_clock_drift_drops_floor_bug :
    clamp_clock_drift 10000000000 100 10 500 = 110 ∧
    (110 : UInt64) < 500 := by
  decide

-- General characterization of the `gcra-floor-clamp` bug in `security/rate_limit_internal.goose:24`.
theorem legacy_clamp_clock_drift_drops_floor_general
    (tat_old now_ns limit_window floor_tat : UInt64)
    (h1 : now_ns.toNat + limit_window.toNat < floor_tat.toNat)
    (h2 : floor_tat.toNat ≤ now_ns.toNat + limit_window.toNat + GCRA_MAX_CLOCK_DRIFT_NS.toNat)
    (h3 : now_ns.toNat + limit_window.toNat + GCRA_MAX_CLOCK_DRIFT_NS.toNat < tat_old.toNat) :
    clamp_clock_drift tat_old now_ns limit_window floor_tat < floor_tat := by
  unfold clamp_clock_drift
  simp only [ct_max_u64_spec, Id.run, pure, Pure.pure]
  have hdt : (add_sat_u64 now_ns (add_sat_u64 limit_window GCRA_MAX_CLOCK_DRIFT_NS)).toNat =
      now_ns.toNat + limit_window.toNat + GCRA_MAX_CLOCK_DRIFT_NS.toNat := by
    have : tat_old.toNat < 2 ^ 64 := tat_old.toBitVec.isLt
    rw [add_sat_u64_toNat, add_sat_u64_toNat]
    simp only [Nat.min_def]
    repeat' split
    all_goals omega
  have hmax : (if floor_tat < add_sat_u64 now_ns (add_sat_u64 limit_window GCRA_MAX_CLOCK_DRIFT_NS)
      then add_sat_u64 now_ns (add_sat_u64 limit_window GCRA_MAX_CLOCK_DRIFT_NS)
      else floor_tat).toNat =
      now_ns.toNat + limit_window.toNat + GCRA_MAX_CLOCK_DRIFT_NS.toNat := by
    split
    · exact hdt
    · rename_i hge
      have hnotlt : ¬ (floor_tat.toNat <
          (add_sat_u64 now_ns (add_sat_u64 limit_window GCRA_MAX_CLOCK_DRIFT_NS)).toNat) :=
        fun hl => hge (UInt64.lt_iff_toNat_lt.mpr hl)
      omega
  have hgt : (!(decide ((if floor_tat < add_sat_u64 now_ns (add_sat_u64 limit_window GCRA_MAX_CLOCK_DRIFT_NS)
      then add_sat_u64 now_ns (add_sat_u64 limit_window GCRA_MAX_CLOCK_DRIFT_NS)
      else floor_tat) < tat_old))) = false := by
    have hlt : (if floor_tat < add_sat_u64 now_ns (add_sat_u64 limit_window GCRA_MAX_CLOCK_DRIFT_NS)
        then add_sat_u64 now_ns (add_sat_u64 limit_window GCRA_MAX_CLOCK_DRIFT_NS)
        else floor_tat) < tat_old :=
      UInt64.lt_iff_toNat_lt.mpr (by omega)
    simp [hlt]
  rw [hgt]
  simp only [Bool.false_eq_true, ↓reduceIte]
  apply UInt64.lt_iff_toNat_lt.mpr
  rw [add_sat_u64_toNat]
  simp only [Nat.min_def]
  split <;> omega

-- Concrete ground-truth checks for the other self-contained helpers.
#guard calc_remaining_burst 50 10 5 20 0 == .ok 4
#guard ceil_ns_to_sec 0 == .ok 0
#guard ceil_ns_to_sec 1 == .ok 1
#guard ceil_ns_to_sec 1000000000 == .ok 1
#guard ceil_ns_to_sec 1000000001 == .ok 2
#guard clamp_edge_max_clients 0 == 1
#guard clamp_edge_max_clients 9999999 == EDGE_MAX_CLIENTS_LIMIT

theorem calc_remaining_burst_le_max (tau_ns t_ns max_burst tat_new now_ns : UInt64) :
    ∃ rem, calc_remaining_burst tau_ns t_ns max_burst tat_new now_ns = .ok rem ∧
      rem ≤ max_burst := by
  unfold calc_remaining_burst
  have ht : 0 < (Hiss.max t_ns 1).toNat := by
    have h1 := UInt64.le_iff_toNat_le.mp (hiss_max_ge_right t_ns 1)
    rw [show (1 : UInt64).toNat = 1 by decide] at h1
    omega
  by_cases h1 : (!(tat_new > add_sat_u64 now_ns (Hiss.max t_ns 1))) = true
  · exact ⟨max_burst, by simp [h1, pure, Except.pure], UInt64.le_iff_toNat_le.mpr (Nat.le_refl _)⟩
  · simp only [h1, Bool.false_eq_true, ↓reduceIte]
    by_cases h2 : (!(tau_ns > sub_sat_u64 tat_new (add_sat_u64 now_ns (Hiss.max t_ns 1)))) = true
    · exact ⟨0, by simp [h2, pure, Except.pure], UInt64.le_iff_toNat_le.mpr (Nat.zero_le _)⟩
    · simp only [h2, Bool.false_eq_true, ↓reduceIte]
      have hdiv := hiss_div_u64_pos
        (tau_ns - sub_sat_u64 tat_new (add_sat_u64 now_ns (Hiss.max t_ns 1)))
        (Hiss.max t_ns 1) ht
      refine ⟨Hiss.min (UInt64.ofNat ((tau_ns - sub_sat_u64 tat_new (add_sat_u64 now_ns (Hiss.max t_ns 1))).toNat /
          (Hiss.max t_ns 1).toNat)) max_burst,
        by simp [hdiv, bind, Except.bind, pure, Except.pure],
        hiss_min_le_right _ max_burst⟩

theorem ceil_ns_to_sec_spec (ns : UInt64) :
    ∃ s, ceil_ns_to_sec ns = .ok s ∧
      s.toNat = if ns.toNat = 0 then 0
                else (Nat.min (ns.toNat + 999999999) (2 ^ 64 - 1)) / 1000000000 := by
  unfold ceil_ns_to_sec
  by_cases h0 : (ns == 0) = true
  · have hns : ns.toNat = 0 := by
      have := congrArg UInt64.toNat (beq_iff_eq.mp h0); simpa using this
    exact ⟨0, by simp [h0, pure, Except.pure], by simp [hns]⟩
  · have hpos : 0 < ns.toNat := by
      apply Classical.byContradiction; intro h
      apply h0; apply beq_iff_eq.mpr; apply UInt64.toNat_inj.mp; change ns.toNat = 0; omega
    by_cases h1 : (ns <= 1000000000) = true
    · have hle : ns.toNat ≤ 1000000000 := by
        have h' : ns ≤ 1000000000 := by simpa using h1
        have := UInt64.le_iff_toNat_le.mp h'
        rw [show (1000000000 : UInt64).toNat = 1000000000 by decide] at this; exact this
      refine ⟨1, by simp only [h0, h1, Bool.false_eq_true, ↓reduceIte, pure, Except.pure], ?_⟩
      have hne0 : ns.toNat ≠ 0 := by omega
      simp only [hne0, ↓reduceIte]
      rw [show (1 : UInt64).toNat = 1 by decide]
      simp only [Nat.min_def]
      split <;> omega
    · have hdiv := hiss_div_u64_pos (add_sat_u64 ns 999999999) 1000000000
        (by rw [show (1000000000 : UInt64).toNat = 1000000000 by decide]; omega)
      rw [show (1000000000 : UInt64).toNat = 1000000000 by decide] at hdiv
      refine ⟨UInt64.ofNat ((add_sat_u64 ns 999999999).toNat / 1000000000), ?_, ?_⟩
      · have hgt : ¬ (ns ≤ 1000000000) := fun hx => h1 (by simpa using hx)
        rw [ite_eq_right h0, ite_eq_right hgt]
        simp only [hdiv]
      · have hne0 : ns.toNat ≠ 0 := by omega
        have hlt64 : (add_sat_u64 ns 999999999).toNat < 2 ^ 64 := (add_sat_u64 ns 999999999).toBitVec.isLt
        rw [ite_eq_right hne0, UInt64.toNat_ofNat',
          Nat.mod_eq_of_lt (Nat.lt_of_le_of_lt (Nat.div_le_self _ _) hlt64),
          add_sat_u64_toNat, show (999999999 : UInt64).toNat = 999999999 by decide]

theorem clamp_edge_max_clients_bounds (max_clients : Int64) :
    1 ≤ clamp_edge_max_clients max_clients ∧
    clamp_edge_max_clients max_clients ≤ EDGE_MAX_CLIENTS_LIMIT := by
  unfold clamp_edge_max_clients Hiss.min Hiss.max
  simp only [Id.run, pure, Pure.pure]
  have h1 : (1 : Int64).toInt = 1 := by decide
  have hm : EDGE_MAX_CLIENTS_LIMIT.toInt = 1048576 := by decide
  constructor
  · by_cases ha : max_clients < 1
    · rw [ite_eq_left ha]
      by_cases hb : EDGE_MAX_CLIENTS_LIMIT < 1
      · rw [ite_eq_left hb]; exact Int64.le_iff_toInt_le.mpr (by have h := Int64.lt_iff_toInt_lt.mp hb; rw [h1, hm] at h; omega)
      · rw [ite_eq_right hb]; exact Int64.le_iff_toInt_le.mpr (by rw [h1]; omega)
    · rw [ite_eq_right ha]
      by_cases hb : EDGE_MAX_CLIENTS_LIMIT < max_clients
      · rw [ite_eq_left hb]; exact Int64.le_iff_toInt_le.mpr (by rw [h1, hm]; omega)
      · rw [ite_eq_right hb]; exact Int64.le_iff_toInt_le.mpr (by
          have hge : ¬ (max_clients.toInt < 1) := fun hx => ha (Int64.lt_iff_toInt_lt.mpr (by rw [h1]; exact hx))
          rw [h1]; omega)
  · by_cases ha : max_clients < 1
    · rw [ite_eq_left ha]
      by_cases hb : EDGE_MAX_CLIENTS_LIMIT < 1
      · rw [ite_eq_left hb]; exact Int64.le_iff_toInt_le.mpr (Int.le_refl _)
      · rw [ite_eq_right hb]; exact Int64.le_iff_toInt_le.mpr (by rw [h1, hm]; omega)
    · rw [ite_eq_right ha]
      by_cases hb : EDGE_MAX_CLIENTS_LIMIT < max_clients
      · rw [ite_eq_left hb]; exact Int64.le_iff_toInt_le.mpr (Int.le_refl _)
      · rw [ite_eq_right hb]; exact Int64.le_iff_toInt_le.mpr (by
          have hle : ¬ (EDGE_MAX_CLIENTS_LIMIT.toInt < max_clients.toInt) :=
            fun hx => hb (Int64.lt_iff_toInt_lt.mpr hx)
          omega)

theorem calc_edge_bucket_cap_ge_min (eff_max : Int64) :
    EDGE_MIN_BUCKET_CAP ≤ calc_edge_bucket_cap eff_max := by
  unfold calc_edge_bucket_cap Hiss.max
  simp only [Id.run, pure, Pure.pure]
  split
  · rename_i hle; exact Int64.le_iff_toInt_le.mpr (Int.le_of_lt (Int64.lt_iff_toInt_lt.mp hle))
  · exact Int64.le_iff_toInt_le.mpr (Int.le_refl _)

end WingProofs.RateLimitLegacyProps

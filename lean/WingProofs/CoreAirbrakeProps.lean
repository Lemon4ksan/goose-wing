-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.CoreAirbrake` (generated from core/time/airbrake.goose).
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.CoreAirbrake

namespace WingProofs.CoreAirbrakeProps

open Hiss
open WingProofs.Gen.CoreAirbrake

#guard (airbrake_arm_header {} 100 50).1 == 150
#guard (airbrake_arm_header {} 0xFFFFFFFFFFFFFFFF 1).1 == 0xFFFFFFFFFFFFFFFF
#guard (airbrake_arm_header { cont_count := 7 } 10 20).2.cont_count == 0
#guard airbrake_header_expired (airbrake_arm_header {} 100 50).2 149 == false
#guard airbrake_header_expired (airbrake_arm_header {} 100 50).2 150 == true

private theorem hc63_64 : UInt64.ofNat (63 % 64) = 63 := rfl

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

private theorem add_sat_u64_toNat (a b : UInt64) :
    (add_sat_u64 a b).toNat = Nat.min (a.toNat + b.toNat) (2 ^ 64 - 1) := by
  unfold add_sat_u64 sat_mask_u64 ct_lt_u64
  dsimp only [Id.run, pure, Pure.pure]
  have hsum_eq :
      Hiss.shr ((~~~(a + b)) &&& a ||| ((~~~(a + b)) ^^^ a) &&& (a + b - a)) 63 &&& 1 =
        if (a + b).toBitVec < a.toBitVec then 1 else 0 := by
    rw [shr_u64_nat_eq, hc63_64]
    apply UInt64.eq_of_toBitVec_eq
    simp only [UInt64.toBitVec_and, UInt64.toBitVec_shiftRight, UInt64.toBitVec_or,
      UInt64.toBitVec_not, UInt64.toBitVec_xor, UInt64.toBitVec_sub, UInt64.toBitVec_add]
    rw [show (63 : UInt64).toBitVec = 63#64 from rfl, BitVec.ushiftRight_eq',
      show (63#64 % 64).toNat = 63 from by decide,
      show (1 : UInt64).toBitVec = 1 from rfl,
      show (63 : Nat) = 64 - 1 from rfl,
      bv_ct_lt_eq (w := 64) (by omega) (a.toBitVec + b.toBitVec) a.toBitVec]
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
    simp only [Nat.min_def]
    split <;> omega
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
    simp only [Nat.min_def]
    split <;> omega

theorem airbrake_reset_clears_all (ab : Airbrake) :
    let r := airbrake_reset ab
    r.header_deadline_ns = 0 ∧
    r.rst_tat_ns = 0 ∧
    r.ping_tat_ns = 0 ∧
    r.settings_tat_ns = 0 ∧
    r.tiny_data_tat_ns = 0 ∧
    r.prio_tat_ns = 0 ∧
    r.cont_count = 0 ∧
    r.empty_streak = 0 := by
  simp [airbrake_reset, Id.run, pure, Pure.pure]

theorem airbrake_reset_idempotent (ab : Airbrake) :
    airbrake_reset (airbrake_reset ab) = airbrake_reset ab := by
  rfl

theorem airbrake_arm_header_spec (ab : Airbrake) (now_ns timeout_ns : UInt64) :
    let r := airbrake_arm_header ab now_ns timeout_ns
    r.1 = add_sat_u64 now_ns timeout_ns ∧
    r.2.header_deadline_ns = r.1 ∧
    r.2.cont_count = 0 ∧
    r.2.rst_tat_ns = ab.rst_tat_ns ∧
    r.2.ping_tat_ns = ab.ping_tat_ns ∧
    r.2.settings_tat_ns = ab.settings_tat_ns ∧
    r.2.tiny_data_tat_ns = ab.tiny_data_tat_ns ∧
    r.2.prio_tat_ns = ab.prio_tat_ns ∧
    r.2.empty_streak = ab.empty_streak := by
  simp [airbrake_arm_header, Id.run, pure, Pure.pure]

theorem airbrake_arm_header_saturates (ab : Airbrake) (now_ns timeout_ns : UInt64) :
    let dl := (airbrake_arm_header ab now_ns timeout_ns).1
    dl.toNat = Nat.min (now_ns.toNat + timeout_ns.toNat) (2 ^ 64 - 1) ∧
    now_ns ≤ dl ∧
    timeout_ns ≤ dl := by
  have hdl : (airbrake_arm_header ab now_ns timeout_ns).1 = add_sat_u64 now_ns timeout_ns :=
    (airbrake_arm_header_spec ab now_ns timeout_ns).1
  have hsat := add_sat_u64_toNat now_ns timeout_ns
  have hn : now_ns.toNat < 2 ^ 64 := now_ns.toBitVec.isLt
  have ht : timeout_ns.toNat < 2 ^ 64 := timeout_ns.toBitVec.isLt
  refine ⟨by rw [hdl, hsat], ?_, ?_⟩
  · apply UInt64.le_iff_toNat_le.mpr; rw [hdl, hsat]
    exact Nat.le_min.mpr ⟨Nat.le_add_right _ _, Nat.le_sub_one_of_lt hn⟩
  · apply UInt64.le_iff_toNat_le.mpr; rw [hdl, hsat]
    exact Nat.le_min.mpr ⟨Nat.le_add_left _ _, Nat.le_sub_one_of_lt ht⟩

theorem airbrake_arm_header_nonzero_preserved (ab : Airbrake) (now_ns timeout_ns : UInt64)
    (h : now_ns ≠ 0 ∨ timeout_ns ≠ 0) :
    (airbrake_arm_header ab now_ns timeout_ns).2.header_deadline_ns ≠ 0 := by
  have hspec := airbrake_arm_header_spec ab now_ns timeout_ns
  have hsat := add_sat_u64_toNat now_ns timeout_ns
  rw [hspec.2.1, hspec.1]
  intro hz
  have h0 : (add_sat_u64 now_ns timeout_ns).toNat = 0 := congrArg UInt64.toNat hz
  rcases h with hn | ht
  · have : 0 < now_ns.toNat :=
      Nat.pos_of_ne_zero (fun e => hn (UInt64.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq e)))
    rw [hsat] at h0
    have hmin_pos : 0 < Nat.min (now_ns.toNat + timeout_ns.toNat) (2 ^ 64 - 1) :=
      Nat.lt_min.mpr ⟨by omega, by decide⟩
    omega
  · have : 0 < timeout_ns.toNat :=
      Nat.pos_of_ne_zero (fun e => ht (UInt64.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq e)))
    rw [hsat] at h0
    have hmin_pos : 0 < Nat.min (now_ns.toNat + timeout_ns.toNat) (2 ^ 64 - 1) :=
      Nat.lt_min.mpr ⟨by omega, by decide⟩
    omega

theorem airbrake_disarm_header_clears (ab : Airbrake) :
    (airbrake_disarm_header ab).header_deadline_ns = 0 ∧
    (airbrake_disarm_header ab).cont_count = 0 ∧
    (airbrake_disarm_header ab).rst_tat_ns = ab.rst_tat_ns ∧
    (airbrake_disarm_header ab).empty_streak = ab.empty_streak := by
  simp [airbrake_disarm_header, Id.run, pure, Pure.pure]

theorem airbrake_zero_deadline_never_expires (ab : Airbrake) (now_ns : UInt64)
    (h : ab.header_deadline_ns = 0) :
    airbrake_header_expired ab now_ns = false := by
  simp [airbrake_header_expired, h, Id.run, pure, Pure.pure]

theorem airbrake_disarmed_never_expires (ab : Airbrake) (now_ns : UInt64) :
    airbrake_header_expired (airbrake_disarm_header ab) now_ns = false := by
  exact airbrake_zero_deadline_never_expires _ now_ns (airbrake_disarm_header_clears ab).1

theorem airbrake_header_expired_monotone (ab : Airbrake) (t1 t2 : UInt64)
    (hle : t1 ≤ t2) (hexp : airbrake_header_expired ab t1 = true) :
    airbrake_header_expired ab t2 = true := by
  unfold airbrake_header_expired at hexp ⊢
  dsimp only [Id.run, pure, Pure.pure] at hexp ⊢
  simp only [Bool.and_eq_true, bne_iff_ne, decide_eq_true_eq] at hexp ⊢
  exact ⟨hexp.1, UInt64.le_trans hexp.2 hle⟩

theorem airbrake_arm_header_expired_at_deadline (ab : Airbrake) (now_ns timeout_ns : UInt64)
    (h : now_ns ≠ 0 ∨ timeout_ns ≠ 0) :
    let r := airbrake_arm_header ab now_ns timeout_ns
    airbrake_header_expired r.2 r.1 = true := by
  have hnz := airbrake_arm_header_nonzero_preserved ab now_ns timeout_ns h
  have hdl := (airbrake_arm_header_spec ab now_ns timeout_ns).2.1
  unfold airbrake_header_expired
  dsimp only [Id.run, pure, Pure.pure]
  simp only [Bool.and_eq_true, bne_iff_ne, decide_eq_true_eq]
  exact ⟨hnz, by rw [hdl]; exact UInt64.le_refl _⟩

theorem airbrake_arm_header_not_expired_before (ab : Airbrake) (now_ns timeout_ns t : UInt64)
    (hlt : t < (airbrake_arm_header ab now_ns timeout_ns).1) :
    airbrake_header_expired (airbrake_arm_header ab now_ns timeout_ns).2 t = false := by
  have hdl := (airbrake_arm_header_spec ab now_ns timeout_ns).2.1
  unfold airbrake_header_expired
  dsimp only [Id.run, pure, Pure.pure]
  rw [hdl, show decide (t >= (airbrake_arm_header ab now_ns timeout_ns).1) = false from
    decide_eq_false (UInt64.not_le.mpr hlt), Bool.and_false]

theorem airbrake_note_cont_cap (ab : Airbrake) (max_cont : UInt16) :
    (airbrake_note_cont ab max_cont).1 = true →
      ab.cont_count < max_cont ∧
      (airbrake_note_cont ab max_cont).2.cont_count = ab.cont_count + 1 ∧
      (airbrake_note_cont ab max_cont).2.cont_count ≤ max_cont := by
  unfold airbrake_note_cont
  dsimp only [Id.run, pure, Pure.pure]
  by_cases hlt : ab.cont_count < max_cont
  · simp only [hlt, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    intro _
    refine ⟨trivial, trivial, ?_⟩
    exact UInt16.le_iff_toNat_le.mpr (by
      have h1 := UInt16.lt_iff_toNat_lt.mp hlt
      have hm : max_cont.toNat < 2 ^ 16 := max_cont.toBitVec.isLt
      rw [UInt16.toNat_add, show (1 : UInt16).toNat = 1 from rfl, Nat.mod_eq_of_lt (by omega)]
      omega)
  · simp [hlt]

theorem airbrake_note_cont_rejects_at_cap (ab : Airbrake) (max_cont : UInt16)
    (hge : ab.cont_count ≥ max_cont) :
    airbrake_note_cont ab max_cont = (false, ab) := by
  unfold airbrake_note_cont
  dsimp only [Id.run, pure, Pure.pure]
  have hnot : ¬(ab.cont_count < max_cont) := UInt16.not_lt.mpr hge
  simp [hnot]

theorem airbrake_note_empty_nonempty_resets (ab : Airbrake) (max_streak : UInt8) :
    airbrake_note_empty ab false max_streak = (true, { ab with empty_streak := 0 }) := by
  rfl

theorem airbrake_note_empty_cap (ab : Airbrake) (max_streak : UInt8) :
    (airbrake_note_empty ab true max_streak).1 = true →
      ab.empty_streak < max_streak ∧
      (airbrake_note_empty ab true max_streak).2.empty_streak = ab.empty_streak + 1 ∧
      (airbrake_note_empty ab true max_streak).2.empty_streak ≤ max_streak := by
  unfold airbrake_note_empty
  dsimp only [Id.run, pure, Pure.pure]
  by_cases hlt : ab.empty_streak < max_streak
  · simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hlt, decide_true]
    intro _
    refine ⟨trivial, trivial, ?_⟩
    exact UInt8.le_iff_toNat_le.mpr (by
      have h1 := UInt8.lt_iff_toNat_lt.mp hlt
      have hm : max_streak.toNat < 2 ^ 8 := max_streak.toBitVec.isLt
      rw [UInt8.toNat_add, show (1 : UInt8).toNat = 1 from rfl, Nat.mod_eq_of_lt (by omega)]
      omega)
  · simp [hlt]

theorem airbrake_note_empty_rejects_at_cap (ab : Airbrake) (max_streak : UInt8)
    (hge : ab.empty_streak ≥ max_streak) :
    airbrake_note_empty ab true max_streak = (false, ab) := by
  unfold airbrake_note_empty
  dsimp only [Id.run, pure, Pure.pure]
  have hnot : ¬(ab.empty_streak < max_streak) := UInt8.not_lt.mpr hge
  simp [hnot]

end WingProofs.CoreAirbrakeProps

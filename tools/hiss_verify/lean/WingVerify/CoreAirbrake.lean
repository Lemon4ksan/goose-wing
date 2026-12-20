-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingModels.CoreAirbrake` (generated from core/time/airbrake.goose).
import Std.Tactic.BVDecide
import WingModels.CoreAirbrake

namespace WingVerify.CoreAirbrake

open Hiss
open WingModels.CoreAirbrake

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

end WingVerify.CoreAirbrake

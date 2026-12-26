-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import WingProofs.Gen.CoreTimeCalendar

/-!
Pure-kernel formal proofs for `core/time/calendar.goose` (`WingProofs.Gen.CoreTimeCalendar`).

Proves proleptic Gregorian calendar invariants:
- `is_leap_year` is total across all `Int64` years (never traps on modulo) and satisfies the exact
  4 / 100 / 400 divisibility rule.
- `days_in_month` is total across all `(year, month : Int64)`, yields `31` for 31-day months,
  `30` for 30-day months, `29`/`28` for February according to `is_leap_year`, and `0` iff
  `month ∉ [1, 12]`.
- Verified Gregorian century and 400-year cycle vectors (`1900`, `2000`, `2024`, `2025`, `2100`, `2400`).
-/

namespace WingProofs.CoreTimeCalendarProps

open Hiss
open WingProofs.Gen.CoreTimeCalendar

private theorem emod_i64_pos_exact (x : Int64) (d : Int64) (hd : 0 < d.toInt) (hd_lt : d.toInt < 2 ^ 63) :
    ∃ r : Int64, Hiss.emod x d = .ok r ∧ r.toInt = x.toInt % d.toInt := by
  unfold Hiss.emod
  have hdz : (d.toInt == 0) = false := beq_false_of_ne (by omega)
  simp only [Hiss.goose_int_toInt_i64, hdz, Bool.false_eq_true, ↓reduceIte]
  refine ⟨GooseInt.ofIntWrap (x.toInt % d.toInt), rfl, ?_⟩
  change (Int64.ofBitVec (BitVec.ofInt 64 (x.toInt % d.toInt))).toInt = x.toInt % d.toInt
  have hlo : 0 ≤ x.toInt % d.toInt := Int.emod_nonneg x.toInt (by omega)
  have hhi : x.toInt % d.toInt < d.toInt := Int.emod_lt_of_pos x.toInt hd
  change (BitVec.ofInt 64 (x.toInt % d.toInt)).toInt = x.toInt % d.toInt
  rw [BitVec.toInt_ofInt]
  exact Int.bmod_eq_of_le (by omega) (by omega)

-- `is_leap_year` is total across every `Int64` year and implements the exact Gregorian
-- 4 / 100 / 400 divisibility rule.
theorem is_leap_year_exact (y : Int64) :
    is_leap_year__i64 y =
      .ok (((y.toInt % 4 == 0) && (y.toInt % 100 != 0)) || (y.toInt % 400 == 0)) := by
  unfold is_leap_year__i64
  obtain ⟨r4, hr4, h4i⟩ := emod_i64_pos_exact y 4 (by decide) (by decide)
  obtain ⟨r100, hr100, h100i⟩ := emod_i64_pos_exact y 100 (by decide) (by decide)
  obtain ⟨r400, hr400, h400i⟩ := emod_i64_pos_exact y 400 (by decide) (by decide)
  have eq0 : ∀ r : Int64, (r == 0) = (r.toInt == 0) := fun r => by
    by_cases h : r = 0
    · subst h; rfl
    · have hne : r.toInt ≠ 0 := fun hi => h (Int64.toBitVec_inj.mp (BitVec.eq_of_toInt_eq hi))
      simp [beq_false_of_ne h, beq_false_of_ne hne]
  have ne0 : ∀ r : Int64, (r != 0) = (r.toInt != 0) := fun r => by
    simp [bne, eq0 r]
  have e4 : (r4 == 0) = (y.toInt % 4 == 0) := by rw [eq0, h4i]; rfl
  have e100 : (r100 != 0) = (y.toInt % 100 != 0) := by rw [ne0, h100i]; rfl
  have e400 : (r400 == 0) = (y.toInt % 400 == 0) := by rw [eq0, h400i]; rfl
  simp only [hr4, bind, Except.bind, pure, Except.pure, e4]
  cases h4 : (y.toInt % 4 == 0)
  · simp [hr400, e400]
  · simp only [↓reduceIte, hr100, e100]
    cases h100 : (y.toInt % 100 != 0)
    · simp [hr400, e400]
    · simp

-- `days_in_month` is total for every `(year, month : Int64)`, returns values strictly in
-- `{0, 28, 29, 30, 31}`, and returns `0` iff `month ∉ [1, 12]`.
theorem days_in_month_total_and_range (y m : Int64) :
    ∃ d : Int64, days_in_month y m = .ok d ∧
      (d = 0 ∨ d = 28 ∨ d = 29 ∨ d = 30 ∨ d = 31) ∧
      (d = 0 ↔ ¬(1 ≤ m.toInt ∧ m.toInt ≤ 12)) := by
  unfold days_in_month
  by_cases h31 : m = 1 ∨ m = 3 ∨ m = 5 ∨ m = 7 ∨ m = 8 ∨ m = 10 ∨ m = 12
  · have hb : (((((((m == 1) || (m == 3)) || (m == 5)) || (m == 7)) || (m == 8)) || (m == 10)) || (m == 12)) = true := by
      rcases h31 with rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> rfl
    refine ⟨31, by simp [hb, pure, Except.pure], Or.inr (Or.inr (Or.inr (Or.inr rfl))), ?_⟩
    constructor
    · intro h; exact absurd h (by decide)
    · intro h; exfalso; apply h
      rcases h31 with rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> decide
  · have hb31 : (((((((m == 1) || (m == 3)) || (m == 5)) || (m == 7)) || (m == 8)) || (m == 10)) || (m == 12)) = false := by
      simp only [Bool.or_eq_false_iff, beq_eq_false_iff_ne]
      exact ⟨⟨⟨⟨⟨⟨fun h => h31 (Or.inl h), fun h => h31 (Or.inr (Or.inl h))⟩,
        fun h => h31 (Or.inr (Or.inr (Or.inl h)))⟩,
        fun h => h31 (Or.inr (Or.inr (Or.inr (Or.inl h))))⟩,
        fun h => h31 (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl h)))))⟩,
        fun h => h31 (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl h))))))⟩,
        fun h => h31 (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr h))))))⟩
    by_cases h30 : m = 4 ∨ m = 6 ∨ m = 9 ∨ m = 11
    · have hb : ((((m == 4) || (m == 6)) || (m == 9)) || (m == 11)) = true := by
        rcases h30 with rfl | rfl | rfl | rfl <;> rfl
      refine ⟨30, by simp [hb31, hb, pure, Except.pure], Or.inr (Or.inr (Or.inr (Or.inl rfl))), ?_⟩
      constructor
      · intro h; exact absurd h (by decide)
      · intro h; exfalso; apply h
        rcases h30 with rfl | rfl | rfl | rfl <;> decide
    · have hb30 : ((((m == 4) || (m == 6)) || (m == 9)) || (m == 11)) = false := by
        simp only [Bool.or_eq_false_iff, beq_eq_false_iff_ne]
        exact ⟨⟨⟨fun h => h30 (Or.inl h), fun h => h30 (Or.inr (Or.inl h))⟩,
          fun h => h30 (Or.inr (Or.inr (Or.inl h)))⟩,
          fun h => h30 (Or.inr (Or.inr (Or.inr h)))⟩
      by_cases h2 : m = 2
      · subst h2
        rw [is_leap_year_exact y]
        cases hc : (((y.toInt % 4 == 0) && (y.toInt % 100 != 0)) || (y.toInt % 400 == 0))
        · refine ⟨28, by simp [bind, Except.bind, pure, Except.pure],
            Or.inr (Or.inl rfl), ⟨fun h => absurd h (by decide),
              fun h => absurd (by decide : 1 ≤ (2 : Int64).toInt ∧ (2 : Int64).toInt ≤ 12) h⟩⟩
        · refine ⟨29, by simp [bind, Except.bind, pure, Except.pure],
            Or.inr (Or.inr (Or.inl rfl)), ⟨fun h => absurd h (by decide),
              fun h => absurd (by decide : 1 ≤ (2 : Int64).toInt ∧ (2 : Int64).toInt ≤ 12) h⟩⟩
      · have hb2 : (m == 2) = false := beq_false_of_ne h2
        refine ⟨0, by simp [hb31, hb30, hb2, pure, Except.pure], Or.inl rfl, ?_⟩
        constructor
        · intro _ ⟨hlo, hhi⟩
          have hmv : m.toInt = 1 ∨ m.toInt = 2 ∨ m.toInt = 3 ∨ m.toInt = 4 ∨ m.toInt = 5 ∨
              m.toInt = 6 ∨ m.toInt = 7 ∨ m.toInt = 8 ∨ m.toInt = 9 ∨ m.toInt = 10 ∨
              m.toInt = 11 ∨ m.toInt = 12 := by omega
          have mk : ∀ k : Int64, m.toInt = k.toInt → m = k := fun k hk =>
            Int64.toBitVec_inj.mp (BitVec.eq_of_toInt_eq hk)
          rcases hmv with h | h | h | h | h | h | h | h | h | h | h | h
          · exact h31 (Or.inl (mk 1 h))
          · exact h2 (mk 2 h)
          · exact h31 (Or.inr (Or.inl (mk 3 h)))
          · exact h30 (Or.inl (mk 4 h))
          · exact h31 (Or.inr (Or.inr (Or.inl (mk 5 h))))
          · exact h30 (Or.inr (Or.inl (mk 6 h)))
          · exact h31 (Or.inr (Or.inr (Or.inr (Or.inl (mk 7 h)))))
          · exact h31 (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (mk 8 h))))))
          · exact h30 (Or.inr (Or.inr (Or.inl (mk 9 h))))
          · exact h31 (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (mk 10 h)))))))
          · exact h30 (Or.inr (Or.inr (Or.inr (mk 11 h))))
          · exact h31 (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (mk 12 h)))))))
        · intro _; rfl

-- February has 29 days in leap years and 28 days in common years.
theorem february_days_exact (y : Int64) :
    days_in_month y 2 =
      .ok (if (((y.toInt % 4 == 0) && (y.toInt % 100 != 0)) || (y.toInt % 400 == 0)) then 29 else 28) := by
  unfold days_in_month
  rw [is_leap_year_exact y]
  simp [bind, Except.bind, pure, Except.pure]

-- Gregorian 400-year leap-year cycle test vectors.
theorem gregorian_cycle_vectors :
    days_in_month 1900 2 = .ok 28 ∧
    days_in_month 2000 2 = .ok 29 ∧
    days_in_month 2024 2 = .ok 29 ∧
    days_in_month 2025 2 = .ok 28 ∧
    days_in_month 2100 2 = .ok 28 ∧
    days_in_month 2400 2 = .ok 29 := by
  decide

#guard is_leap_year__i64 2000 == .ok true
#guard is_leap_year__i64 1900 == .ok false
#guard is_leap_year__i64 2024 == .ok true
#guard is_leap_year__i64 2026 == .ok false
#guard days_in_month 2026 0 == .ok 0
#guard days_in_month 2026 13 == .ok 0
#guard days_in_month 2026 4 == .ok 30
#guard days_in_month 2026 12 == .ok 31

end WingProofs.CoreTimeCalendarProps

-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import WingProofs.Gen.CoreTimeTime

/-!
Pure-kernel formal proofs for `core/time/time.goose` (`WingProofs.Gen.CoreTimeTime`).

Proves `Time` instant ordering and UTC normalization invariants:
- `compare` is reflexive (`compare t t = 0`), antisymmetric (`compare a b = -compare b a`),
  transitive, takes values strictly in `{-1, 0, 1}`, and equals `0` iff `wall_sec` and `nsec` match.
- `before` / `after` duality (`before a b = after b a`), irreflexivity, and mutual exclusion.
- `utc` sets `tz_offset = 0`, is idempotent (`utc (utc t) = utc t`), and preserves instant identity
  (`compare (utc t) t = 0`, `unix_1 (utc t) = unix_1 t`, `is_zero (utc t) = is_zero t`).
-/

namespace WingProofs.CoreTimeTimeProps

open Hiss
open WingProofs.Gen.CoreTimeTime

-- `compare` is reflexive.
theorem compare_refl (t : Time) : Gen.CoreTimeTime.compare__Time__Time t t = 0 := by
  unfold Gen.CoreTimeTime.compare__Time__Time
  simp [Id.run, pure, Pure.pure]

-- `compare` only ever produces `-1`, `0`, or `1`.
theorem compare_range (a b : Time) :
    Gen.CoreTimeTime.compare__Time__Time a b = -1 ∨ Gen.CoreTimeTime.compare__Time__Time a b = 0 ∨ Gen.CoreTimeTime.compare__Time__Time a b = 1 := by
  unfold Gen.CoreTimeTime.compare__Time__Time
  dsimp only [Id.run, pure, Pure.pure]
  split
  · split
    · exact Or.inl rfl
    · exact Or.inr (Or.inr rfl)
  · split
    · split
      · exact Or.inl rfl
      · exact Or.inr (Or.inr rfl)
    · exact Or.inr (Or.inl rfl)

-- `compare a b = 0` iff `a` and `b` represent the same instant (`wall_sec` and `nsec` agree),
-- independent of `tz_offset`.
theorem compare_zero_iff (a b : Time) :
    Gen.CoreTimeTime.compare__Time__Time a b = 0 ↔ a.wall_sec = b.wall_sec ∧ a.nsec = b.nsec := by
  unfold Gen.CoreTimeTime.compare__Time__Time
  dsimp only [Id.run, pure, Pure.pure]
  by_cases hw : a.wall_sec = b.wall_sec
  · simp only [hw, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte]
    by_cases hn : a.nsec = b.nsec
    · simp [hn]
    · simp only [bne_iff_ne.mpr hn, ↓reduceIte]
      split <;> exact ⟨fun h => absurd h (by decide), fun h => absurd h.2 hn⟩
  · simp only [bne_iff_ne.mpr hw, ↓reduceIte]
    split <;> exact ⟨fun h => absurd h (by decide), fun h => absurd h.1 hw⟩

-- `compare` is strictly antisymmetric (`compare a b = -compare b a`).
theorem compare_antisymm (a b : Time) :
    Gen.CoreTimeTime.compare__Time__Time a b = -Gen.CoreTimeTime.compare__Time__Time b a := by
  unfold Gen.CoreTimeTime.compare__Time__Time
  dsimp only [Id.run, pure, Pure.pure]
  by_cases hw : a.wall_sec = b.wall_sec
  · simp only [hw, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte]
    by_cases hn : a.nsec = b.nsec
    · simp [hn]
    · have hne1 : (a.nsec != b.nsec) = true := bne_iff_ne.mpr hn
      have hne2 : (b.nsec != a.nsec) = true := bne_iff_ne.mpr (Ne.symm hn)
      simp only [hne1, hne2, ↓reduceIte]
      by_cases hlt : a.nsec < b.nsec
      · have hgt : ¬(b.nsec < a.nsec) := by
          have h1 := Int32.lt_iff_toInt_lt.mp hlt
          intro h2; have := Int32.lt_iff_toInt_lt.mp h2; omega
        simp [hlt, hgt]
      · have hgt : b.nsec < a.nsec := by
          have h1 : ¬(a.nsec.toInt < b.nsec.toInt) := fun h => hlt (Int32.lt_iff_toInt_lt.mpr h)
          have hne_i : a.nsec.toInt ≠ b.nsec.toInt :=
            fun hi => hn (Int32.toBitVec_inj.mp (BitVec.eq_of_toInt_eq hi))
          exact Int32.lt_iff_toInt_lt.mpr (by omega)
        simp [hlt, hgt]
  · have hne1 : (a.wall_sec != b.wall_sec) = true := bne_iff_ne.mpr hw
    have hne2 : (b.wall_sec != a.wall_sec) = true := bne_iff_ne.mpr (Ne.symm hw)
    simp only [hne1, hne2, ↓reduceIte]
    by_cases hlt : a.wall_sec < b.wall_sec
    · have hgt : ¬(b.wall_sec < a.wall_sec) := by
        have h1 := Int64.lt_iff_toInt_lt.mp hlt
        intro h2; have := Int64.lt_iff_toInt_lt.mp h2; omega
      simp [hlt, hgt]
    · have hgt : b.wall_sec < a.wall_sec := by
        have h1 : ¬(a.wall_sec.toInt < b.wall_sec.toInt) := fun h => hlt (Int64.lt_iff_toInt_lt.mpr h)
        have hne_i : a.wall_sec.toInt ≠ b.wall_sec.toInt :=
          fun hi => hw (Int64.toBitVec_inj.mp (BitVec.eq_of_toInt_eq hi))
        exact Int64.lt_iff_toInt_lt.mpr (by omega)
      simp [hlt, hgt]

-- Exact lexicographic characterization of `before`.
theorem before_iff (a b : Time) :
    before a b = true ↔ a.wall_sec < b.wall_sec ∨ (a.wall_sec = b.wall_sec ∧ a.nsec < b.nsec) := by
  unfold before Gen.CoreTimeTime.compare__Time__Time
  dsimp only [Id.run, pure, Pure.pure]
  by_cases hw : a.wall_sec = b.wall_sec
  · simp only [hw, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte]
    have hnlt_w : ¬(b.wall_sec < b.wall_sec) := by
      intro h; have := Int64.lt_iff_toInt_lt.mp h; omega
    by_cases hn : a.nsec = b.nsec
    · simp only [hn, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte]
      have hnlt_n : ¬(b.nsec < b.nsec) := by
        intro h; have := Int32.lt_iff_toInt_lt.mp h; omega
      simp [hnlt_w, hnlt_n]
    · simp only [bne_iff_ne.mpr hn, ↓reduceIte]
      by_cases hlt : a.nsec < b.nsec
      · simp [hlt]
      · simp [hlt, hnlt_w]
  · simp only [bne_iff_ne.mpr hw, ↓reduceIte]
    by_cases hlt : a.wall_sec < b.wall_sec
    · simp [hlt]
    · simp [hlt, hw]

-- `before` is strictly transitive.
theorem before_trans (a b c : Time)
    (hab : before a b = true) (hbc : before b c = true) :
    before a c = true := by
  rw [before_iff] at hab hbc ⊢
  rcases hab with h1 | ⟨hw1, hn1⟩
  · rcases hbc with h2 | ⟨hw2, _⟩
    · left
      have := Int64.lt_iff_toInt_lt.mp h1
      have := Int64.lt_iff_toInt_lt.mp h2
      exact Int64.lt_iff_toInt_lt.mpr (by omega)
    · left; rw [← hw2]; exact h1
  · rcases hbc with h2 | ⟨hw2, hn2⟩
    · left; rw [hw1]; exact h2
    · right; refine ⟨hw1.trans hw2, ?_⟩
      have := Int32.lt_iff_toInt_lt.mp hn1
      have := Int32.lt_iff_toInt_lt.mp hn2
      exact Int32.lt_iff_toInt_lt.mpr (by omega)

-- Duality: `before a b = after b a`, and `before` / `after` are mutually exclusive and irreflexive.
theorem before_after_duality (a b : Time) :
    before a b = after b a ∧
    !(before a b && after a b) = true ∧
    before a a = false ∧
    after a a = false := by
  have hdual : before a b = after b a := by
    unfold before after
    dsimp only [Id.run, pure, Pure.pure]
    rw [compare_antisymm a b]
    rcases compare_range b a with h | h | h <;> rw [h] <;> decide
  have hexcl : !(before a b && after a b) = true := by
    unfold before after
    dsimp only [Id.run, pure, Pure.pure]
    rcases compare_range a b with h | h | h <;> rw [h] <;> decide
  have hirr_b : before a a = false := by
    unfold before; dsimp only [Id.run, pure, Pure.pure]; rw [compare_refl]; decide
  have hirr_a : after a a = false := by
    unfold after; dsimp only [Id.run, pure, Pure.pure]; rw [compare_refl]; decide
  exact ⟨hdual, hexcl, hirr_b, hirr_a⟩

-- `utc` zeroes `tz_offset`, is idempotent, and preserves instant identity (`compare`, `unix_1`, `is_zero`).
theorem utc_invariants (t : Time) :
    tz_offset (utc t) = 0 ∧
    utc (utc t) = utc t ∧
    Gen.CoreTimeTime.compare__Time__Time (utc t) t = 0 ∧
    unix_1 (utc t) = unix_1 t ∧
    is_zero__Time (utc t) = is_zero__Time t := by
  refine ⟨rfl, rfl, (compare_zero_iff (utc t) t).mpr ⟨rfl, rfl⟩, rfl, rfl⟩

#guard Gen.CoreTimeTime.compare__Time__Time { wall_sec := 10, nsec := 5 } { wall_sec := 10, nsec := 6 } == -1
#guard Gen.CoreTimeTime.compare__Time__Time { wall_sec := 10, nsec := 5, tz_offset := 3600 } { wall_sec := 10, nsec := 5, tz_offset := -3600 } == 0
#guard before { wall_sec := 10, nsec := 5 } { wall_sec := 10, nsec := 6 } == true
#guard after { wall_sec := 10, nsec := 6 } { wall_sec := 10, nsec := 5 } == true
#guard is_zero__Time { wall_sec := 0, nsec := 0, tz_offset := 3600 } == true

end WingProofs.CoreTimeTimeProps

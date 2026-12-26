-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import WingProofs.Gen.CoreMathRandom

/-!
Pure-kernel formal proofs for `core/math/random.goose` (`WingProofs.Gen.CoreMathRandom`).

Proves WyRand PRNG state progression and Lemire fast-range invariants:
- `splitmix64` advances the state by the odd Weyl constant `0x9e3779b97f4a7c15` (bijective, never a fixed point).
- `new_wyrand` ALWAYS produces a non-zero initial state (even when seeded with `0`).
- `next_u64` advances state by the odd constant `WYP0_V42` (bijective full-period Weyl sequence, never fixed).
- `next_u32` advances state identically to `next_u64` and returns its top 32 bits.
- `fast_range_biased_u64` (Lemire's 64x64->128 high-word range reduction) strictly obeys
  `fast_range_biased_u64 w range < range` for every `w : UInt64` and `range > 0`, and returns `0`
  for `range = 0` or `range = 1`.
-/

namespace WingProofs.CoreMathRandomProps

open Hiss
open WingProofs.Gen.CoreMathRandom

private theorem u64_add_ne_self (x c : UInt64) (hc : c ≠ 0) : x + c ≠ x := by
  intro h
  have hn := congrArg UInt64.toNat h
  rw [UInt64.toNat_add] at hn
  have hx : x.toNat < 2 ^ 64 := x.toBitVec.isLt
  have hcl : c.toNat < 2 ^ 64 := c.toBitVec.isLt
  have hcnz : c.toNat ≠ 0 := fun h0 => hc (UInt64.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq h0))
  omega

-- `splitmix64` state advances by `0x9e3779b97f4a7c15`, is injective, and has no fixed points.
theorem splitmix64_state_advances (seed : UInt64) :
    (splitmix64 seed).2 = seed + 0x9e3779b97f4a7c15 ∧
    (splitmix64 seed).2 ≠ seed := by
  unfold splitmix64
  dsimp only [Id.run, pure, Pure.pure]
  exact ⟨rfl, u64_add_ne_self seed 0x9e3779b97f4a7c15 (by decide)⟩

-- `new_wyrand` NEVER produces a zero state for any `seed : UInt64` (including `seed = 0`).
theorem new_wyrand_state_nonzero (seed : UInt64) :
    (new_wyrand seed).state ≠ 0 := by
  unfold new_wyrand
  dsimp only [Id.run, pure, Pure.pure]
  by_cases h0 : seed = 0
  · subst h0
    simp only [beq_self_eq_true, ↓reduceIte, splitmix64, Id.run, pure, Pure.pure, Hiss.shr_u64_nat_eq]
    decide
  · simp only [beq_false_of_ne h0, Bool.false_eq_true, ↓reduceIte]
    exact h0

-- `next_u64` advances `rng.state` by the odd constant `WYP0_V42`, has no fixed points,
-- and is injective on states (full 2^64 Weyl-sequence period).
theorem next_u64_state_invariants (rng : WyRand) :
    (next_u64 rng).2.state = rng.state + WYP0_V42 ∧
    (next_u64 rng).2.state ≠ rng.state ∧
    (WYP0_V42 &&& 1) = 1 := by
  unfold next_u64
  dsimp only [Id.run, pure, Pure.pure]
  exact ⟨rfl, u64_add_ne_self rng.state WYP0_V42 (by decide), by decide⟩

theorem next_u64_state_injective (r1 r2 : WyRand)
    (h : (next_u64 r1).2 = (next_u64 r2).2) : r1 = r2 := by
  cases r1 with | mk s1 =>
  cases r2 with | mk s2 =>
  have hs := congrArg WyRand.state h
  unfold next_u64 at hs
  dsimp only [Id.run, pure, Pure.pure] at hs
  have heq : s1 = s2 := by
    have hn := congrArg UInt64.toNat hs
    rw [UInt64.toNat_add, UInt64.toNat_add] at hn
    have h1 : s1.toNat < 2 ^ 64 := s1.toBitVec.isLt
    have h2 : s2.toNat < 2 ^ 64 := s2.toBitVec.isLt
    have hw : WYP0_V42.toNat < 2 ^ 64 := WYP0_V42.toBitVec.isLt
    have hs1 : s1.toBitVec.toNat = s1.toNat := rfl
    have hs2 : s2.toBitVec.toNat = s2.toNat := rfl
    exact UInt64.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq (by omega))
  rw [heq]

-- `next_u32` advances state identically to `next_u64` and extracts the upper 32 bits of its output.
theorem next_u32_eq_high32 (rng : WyRand) :
    (next_u32 rng).2 = (next_u64 rng).2 ∧
    (next_u32 rng).1 = (Hiss.cast (Hiss.shr (next_u64 rng).1 32) : UInt32) := by
  unfold next_u32
  dsimp only [Id.run, pure, Pure.pure]
  exact ⟨rfl, rfl⟩

-- Lemire fast-range bound: for EVERY `random_word : UInt64` and `range > 0`,
-- `fast_range_biased_u64 random_word range < range`.
theorem fast_range_biased_u64_lt_range (random_word range : UInt64) (hpos : 0 < range) :
    fast_range_biased_u64 random_word range < range := by
  unfold fast_range_biased_u64 WingProofs.Gen.CoreMathRandom.mul_wide_u64 Hiss.mulhi_u64
  dsimp only [Id.run, pure, Pure.pure]
  rw [UInt64.lt_iff_toNat_lt]
  have hr_pos : 0 < range.toNat := UInt64.lt_iff_toNat_lt.mp hpos
  have hw_lt : random_word.toNat < 2 ^ 64 := random_word.toBitVec.isLt
  have hr_lt : range.toNat < 2 ^ 64 := range.toBitVec.isLt
  have hprod_lt : random_word.toNat * range.toNat < range.toNat * 2 ^ 64 := by
    rw [Nat.mul_comm range.toNat (2 ^ 64)]
    exact Nat.mul_lt_mul_of_pos_right hw_lt hr_pos
  have hdiv_lt : (random_word.toNat * range.toNat) / 2 ^ 64 < range.toNat :=
    Nat.div_lt_of_lt_mul (by rw [Nat.mul_comm (2 ^ 64)]; exact hprod_lt)
  have hmod : ((random_word.toNat * range.toNat) / 2 ^ 64) % 2 ^ 64 =
      (random_word.toNat * range.toNat) / 2 ^ 64 := Nat.mod_eq_of_lt (by omega)
  change ((random_word.toNat * range.toNat) / 2 ^ 64) % 2 ^ 64 < range.toNat
  rw [hmod]
  exact hdiv_lt

-- Edge cases: `range = 0` or `range = 1` always produces `0`.
theorem fast_range_biased_u64_zero_and_one (random_word : UInt64) :
    fast_range_biased_u64 random_word 0 = 0 ∧
    fast_range_biased_u64 random_word 1 = 0 := by
  unfold fast_range_biased_u64 WingProofs.Gen.CoreMathRandom.mul_wide_u64 Hiss.mulhi_u64
  dsimp only [Id.run, pure, Pure.pure]
  have hw_lt : random_word.toNat < 2 ^ 64 := random_word.toBitVec.isLt
  constructor
  · apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change (random_word.toNat * 0 / 2 ^ 64) % 2 ^ 64 = 0; simp
  · apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change (random_word.toNat * 1 / 2 ^ 64) % 2 ^ 64 = 0
    rw [Nat.mul_one, Nat.div_eq_of_lt hw_lt]

#guard (new_wyrand 0).state != 0
#guard (new_wyrand 42).state == 42
#guard fast_range_biased_u64 0xFFFFFFFFFFFFFFFF 100 == 99
#guard fast_range_biased_u64 0 100 == 0
#guard fast_range_biased_u64 0x8000000000000000 100 == 50

end WingProofs.CoreMathRandomProps

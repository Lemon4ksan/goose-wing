-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import Hiss
import WingProofs.Gen.HttpProblem

namespace WingProofs.HttpProblemProps

open WingProofs.Gen.HttpProblem

theorem location_wire_name_injective (a b : ValidationLocation)
    (heq : location_wire_name a = location_wire_name b) :
    a = b := by
  cases a <;> cases b <;> first | rfl | exact absurd heq (by decide)

theorem location_wire_name_nonempty (loc : ValidationLocation) :
    (location_wire_name loc).size > 0 := by
  cases loc <;> decide

theorem is_valid_problem_iff (vp : ValidationProblem) (hlen : vp.errors.size < 2 ^ 63) :
    is_valid_problem vp = true ↔ vp.errors.size = 0 ∧ vp.overflowed = false := by
  unfold is_valid_problem
  simp only [Id.run, pure, Pure.pure, Bool.and_eq_true, beq_iff_eq, Bool.not_eq_true']
  constructor
  · intro ⟨h1, h2⟩
    have hsz := congrArg Int64.toInt h1
    rw [Hiss.int64_len_toInt vp.errors hlen] at hsz
    have h0 : (0 : Int64).toInt = 0 := rfl; rw [h0] at hsz
    exact ⟨by omega, h2⟩
  · intro ⟨h1, h2⟩
    refine ⟨Int64.toInt_inj.mp ?_, h2⟩
    rw [Hiss.int64_len_toInt vp.errors hlen, h1]; rfl

theorem is_valid_problem_overflowed_false (vp : ValidationProblem) (hov : vp.overflowed = true) :
    is_valid_problem vp = false := by
  unfold is_valid_problem
  simp [hov, Id.run, pure, Pure.pure]

theorem is_valid_problem_default_true :
    is_valid_problem {} = true := by
  decide

end WingProofs.HttpProblemProps

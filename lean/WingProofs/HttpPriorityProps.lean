-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Pure-kernel formal proofs over `WingProofs.Gen.HttpPriority`
-- (translated from goose-wing/http/priority.goose, RFC 9218 Extensible Prioritization Scheme).
import Hiss
import WingProofs.Gen.HttpPriority

namespace WingProofs.HttpPriorityProps

open Hiss
open WingProofs.Gen.HttpPriority

theorem priority_default_spec (inc : Bool) :
    let p := priority_default inc
    p.urgency = 3 ∧ p.incremental = inc := by
  unfold priority_default PRIORITY_URGENCY_DEFAULT
  simp [Id.run, pure, Pure.pure]

theorem priority_is_default_iff (p : PriorityParam) :
    priority_is_default p = true ↔ p.urgency = 3 ∧ p.incremental = false := by
  unfold priority_is_default PRIORITY_URGENCY_DEFAULT
  simp [Id.run, pure, Pure.pure]

theorem priority_default_false_is_default :
    priority_is_default (priority_default false) = true ∧
    priority_is_default (priority_default true) = false := by
  decide

theorem is_valid_urgency_iff (u : Int64) :
    is_valid_urgency u = true ↔ 0 ≤ u.toInt ∧ u.toInt ≤ 7 := by
  unfold is_valid_urgency
  simp only [Id.run, pure, Pure.pure, Bool.and_eq_true, decide_eq_true_eq, ge_iff_le,
    Int64.le_iff_toInt_le]
  have h0 : (0 : Int64).toInt = 0 := rfl
  have h7 : (7 : Int64).toInt = 7 := rfl
  rw [h0, h7]

end WingProofs.HttpPriorityProps

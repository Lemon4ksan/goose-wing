-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import Hiss
import WingProofs.Gen.HttpCacheValidators

namespace WingProofs.HttpCacheValidatorsProps

open WingProofs.Gen.HttpCacheValidators

theorem weak_eq_invalid_false (a b : EntityTag) (h : a.valid = false ∨ b.valid = false) :
    weak_eq a b = .ok false := by
  unfold weak_eq
  rcases h with ha | hb
  · simp [ha, pure, Except.pure]
  · simp [hb, pure, Except.pure]

theorem strong_eq_invalid_or_weak_false (a b : EntityTag)
    (h : a.valid = false ∨ b.valid = false ∨ a.is_weak = true ∨ b.is_weak = true) :
    strong_eq a b = .ok false := by
  unfold strong_eq
  rcases h with ha | hb | hwa | hwb
  · simp [ha, pure, Except.pure]
  · simp [hb, pure, Except.pure]
  · simp [hwa, pure, Except.pure]
  · simp [hwb, pure, Except.pure]

theorem strong_eq_implies_weak_eq (a b : EntityTag)
    (hs : strong_eq a b = .ok true) :
    weak_eq a b = .ok true := by
  unfold strong_eq at hs
  unfold weak_eq
  cases hc : !(((a.valid && b.valid) && (!a.is_weak)) && (!b.is_weak))
  · have hv : (a.valid && b.valid) = true := by
      cases hv0 : (a.valid && b.valid)
      · simp [hv0] at hc
      · rfl
    simp only [hc, Bool.false_eq_true, ite_false] at hs
    simp only [hv, Bool.not_true, Bool.false_eq_true, ite_false]
    exact hs
  · simp only [hc, ite_true, pure, Except.pure, Except.ok.injEq] at hs
    exact Bool.noConfusion hs

theorem strong_eq_iff_weak_eq_when_both_strong (a b : EntityTag)
    (ha : a.is_weak = false) (hb : b.is_weak = false) :
    strong_eq a b = weak_eq a b := by
  unfold strong_eq weak_eq
  simp [ha, hb]

theorem validators_rfc9110_vectors :
    weak_eq { is_weak := true, tag := #[49], valid := true }
            { is_weak := false, tag := #[49], valid := true } = .ok true ∧
    strong_eq { is_weak := true, tag := #[49], valid := true }
              { is_weak := false, tag := #[49], valid := true } = .ok false ∧
    strong_eq { is_weak := false, tag := #[49, 50, 51, 52], valid := true }
              { is_weak := false, tag := #[49, 50, 51, 52], valid := true } = .ok true ∧
    weak_eq { is_weak := false, tag := #[49], valid := true }
            { is_weak := false, tag := #[50], valid := true } = .ok false := by
  decide

end WingProofs.HttpCacheValidatorsProps

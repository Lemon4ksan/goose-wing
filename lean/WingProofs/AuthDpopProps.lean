-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.AuthDpop`
-- (generated from auth/dpop_leaf_internal.goose). RFC 9449 §4.3.
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.AuthDpop

namespace WingProofs.AuthDpopProps

open Hiss
open WingProofs.Gen.AuthDpop

#guard dpop_ec_curve_coord_len #[80, 45, 50, 53, 54] == 32
#guard dpop_ec_curve_coord_len #[80, 45, 51, 56, 52] == 48
#guard dpop_ec_curve_coord_len #[80, 45, 53, 50, 49] == 66
#guard dpop_ec_curve_coord_len #[69, 100, 50, 53, 53, 49, 57] == 0
#guard is_asymmetric_dpop_alg #[69, 100, 68, 83, 65] == true
#guard is_asymmetric_dpop_alg #[110, 111, 110, 101] == false
#guard is_asymmetric_dpop_alg #[72, 83, 50, 53, 54] == false

theorem dpop_ec_curve_coord_len_values (crv : Array UInt8) :
    dpop_ec_curve_coord_len crv = 0 ∨
    dpop_ec_curve_coord_len crv = 32 ∨
    dpop_ec_curve_coord_len crv = 48 ∨
    dpop_ec_curve_coord_len crv = 66 := by
  unfold dpop_ec_curve_coord_len
  dsimp only [Id.run, pure, Pure.pure]
  by_cases h1 : crv = #[80, 45, 50, 53, 54]
  · simp [h1]
  · by_cases h2 : crv = #[80, 45, 51, 56, 52]
    · simp [h2]
    · by_cases h3 : crv = #[80, 45, 53, 50, 49]
      · simp [h3]
      · simp [h1, h2, h3]

-- RFC 9449 §4.3: DPoP proofs MUST reject symmetric (HS*) and unsecured ("none") algorithms.
theorem is_asymmetric_dpop_alg_rejects_none_and_hmac :
    is_asymmetric_dpop_alg #[110, 111, 110, 101] = false ∧
    is_asymmetric_dpop_alg #[72, 83, 50, 53, 54] = false ∧
    is_asymmetric_dpop_alg #[72, 83, 51, 56, 52] = false ∧
    is_asymmetric_dpop_alg #[72, 83, 53, 49, 50] = false ∧
    is_asymmetric_dpop_alg #[] = false := by
  decide

theorem is_asymmetric_dpop_alg_iff (alg : Array UInt8) :
    is_asymmetric_dpop_alg alg = true ↔
      alg = #[69, 100, 68, 83, 65] ∨
      alg = #[69, 83, 50, 53, 54] ∨ alg = #[69, 83, 51, 56, 52] ∨ alg = #[69, 83, 53, 49, 50] ∨
      alg = #[82, 83, 50, 53, 54] ∨ alg = #[82, 83, 51, 56, 52] ∨ alg = #[82, 83, 53, 49, 50] ∨
      alg = #[80, 83, 50, 53, 54] ∨ alg = #[80, 83, 51, 56, 52] ∨ alg = #[80, 83, 53, 49, 50] := by
  unfold is_asymmetric_dpop_alg
  dsimp only [Id.run, pure, Pure.pure]
  simp only [Bool.or_eq_true, beq_iff_eq, or_assoc]

theorem dpop_rsa_alg_implies_asymmetric (alg : Array UInt8)
    (h : (dpop_rsa_alg_bits alg).2.2 = true) :
    is_asymmetric_dpop_alg alg = true := by
  unfold dpop_rsa_alg_bits at h
  unfold is_asymmetric_dpop_alg
  dsimp only [Id.run, pure, Pure.pure] at *
  by_cases h1 : alg = #[82, 83, 50, 53, 54]
  · simp [h1]
  · by_cases h2 : alg = #[82, 83, 51, 56, 52]
    · simp [h2]
    · by_cases h3 : alg = #[82, 83, 53, 49, 50]
      · simp [h3]
      · by_cases h4 : alg = #[80, 83, 50, 53, 54]
        · simp [h4]
        · by_cases h5 : alg = #[80, 83, 51, 56, 52]
          · simp [h5]
          · by_cases h6 : alg = #[80, 83, 53, 49, 50]
            · simp [h6]
            · simp [h1, h2, h3, h4, h5, h6] at h

theorem dpop_rsa_alg_bits_values (alg : Array UInt8) :
    let (bits, _, ok) := dpop_rsa_alg_bits alg
    (ok = true → bits = 256 ∨ bits = 384 ∨ bits = 512) ∧
    (ok = false → bits = 0) := by
  unfold dpop_rsa_alg_bits
  dsimp only [Id.run, pure, Pure.pure]
  by_cases h1 : alg = #[82, 83, 50, 53, 54]
  · simp [h1]
  · by_cases h2 : alg = #[82, 83, 51, 56, 52]
    · simp [h2]
    · by_cases h3 : alg = #[82, 83, 53, 49, 50]
      · simp [h3]
      · by_cases h4 : alg = #[80, 83, 50, 53, 54]
        · simp [h4]
        · by_cases h5 : alg = #[80, 83, 51, 56, 52]
          · simp [h5]
          · by_cases h6 : alg = #[80, 83, 53, 49, 50]
            · simp [h6]
            · simp [h1, h2, h3, h4, h5, h6]

end WingProofs.AuthDpopProps

-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import Hiss
import WingProofs.Gen.HttpSigInternal

namespace WingProofs.HttpSigInternalProps

open WingProofs.Gen.HttpSigInternal

theorem is_default_port_nonpos_true (scheme : Array UInt8) (port : Int32) (hle : port ≤ 0) :
    is_default_port scheme port = .ok true := by
  unfold is_default_port
  simp [hle, pure, Except.pure]

theorem is_default_port_rfc9421_vectors :
    is_default_port #[104, 116, 116, 112] 80 = .ok true ∧
    is_default_port #[104, 116, 116, 112] 443 = .ok false ∧
    is_default_port #[104, 116, 116, 112, 115] 443 = .ok true ∧
    is_default_port #[119, 115] 80 = .ok true ∧
    is_default_port #[119, 115, 115] 443 = .ok true := by
  decide

theorem is_valid_component_base_forbids_signature_params :
    is_valid_component_base
      #[64, 115, 105, 103, 110, 97, 116, 117, 114, 101, 45, 112, 97, 114, 97, 109, 115] =
      .ok false := by
  decide

theorem is_valid_component_base_empty_false :
    is_valid_component_base #[] = .ok false := by
  decide

theorem is_valid_component_base_derived_iff (base : Array UInt8)
    (hpos : 0 < base.size) (hlen : base.size < 2 ^ 63)
    (hne : base ≠ #[64, 115, 105, 103, 110, 97, 116, 117, 114, 101, 45, 112, 97, 114, 97, 109, 115])
    (hat : base[0] = 64) :
    is_valid_component_base base = .ok (is_valid_derived_sig_component base) := by
  unfold is_valid_component_base
  have hgt : Hiss.len base > 0 := by
    rw [gt_iff_lt, Int64.lt_iff_toInt_lt, Hiss.int64_len_toInt base hlen]
    have h0 : (0 : Int64).toInt = 0 := rfl; rw [h0]; omega
  have hg0 : Hiss.get base 0 = .ok 64 := by
    rw [Hiss.get_of_bounds base 0 (by decide) (by change 0 < base.size; omega)]
    exact congrArg Except.ok hat
  simp [hgt, bne_iff_ne.mpr hne, hg0, Hiss.bind_ok, pure, Except.pure]

theorem count_component_transforms_bounds (spec : SigComponentSpec) :
    0 ≤ count_component_transforms spec ∧ count_component_transforms spec ≤ 3 := by
  unfold count_component_transforms
  simp only [Id.run, pure, Pure.pure]
  cases spec.has_sf <;> cases spec.has_bs <;> cases spec.has_key <;> decide

theorem expected_comp_param_mask_injective (a b : SigComponentSpec)
    (heq : expected_comp_param_mask a = expected_comp_param_mask b) :
    a.has_req = b.has_req ∧ a.has_sf = b.has_sf ∧ a.has_bs = b.has_bs ∧
    a.has_tr = b.has_tr ∧ a.has_key = b.has_key ∧ a.has_name = b.has_name := by
  unfold expected_comp_param_mask at heq
  simp only [Id.run, pure, Pure.pure] at heq
  cases h1 : a.has_req <;> cases h2 : a.has_sf <;> cases h3 : a.has_bs <;>
  cases h4 : a.has_tr <;> cases h5 : a.has_key <;> cases h6 : a.has_name <;>
  cases g1 : b.has_req <;> cases g2 : b.has_sf <;> cases g3 : b.has_bs <;>
  cases g4 : b.has_tr <;> cases g5 : b.has_key <;> cases g6 : b.has_name <;>
  simp [h1, h2, h3, h4, h5, h6, g1, g2, g3, g4, g5, g6] at heq ⊢

theorem is_valid_rsa_modulus_2048_len_bounds (n_be : Array UInt8)
    (hoob : n_be.size < 256 ∨ n_be.size > 512) (hlen : n_be.size < 2 ^ 63) :
    is_valid_rsa_modulus_2048 n_be = .ok false := by
  unfold is_valid_rsa_modulus_2048
  have hc : ((Hiss.len n_be >= 256) && (Hiss.len n_be <= 512)) = false := by
    cases h : ((Hiss.len n_be >= 256) && (Hiss.len n_be <= 512))
    · rfl
    · exfalso
      simp only [Bool.and_eq_true, decide_eq_true_eq] at h
      have h1 := Int64.le_iff_toInt_le.mp h.1
      have h2 := Int64.le_iff_toInt_le.mp h.2
      rw [Hiss.int64_len_toInt n_be hlen] at h1 h2
      have c256 : (256 : Int64).toInt = 256 := rfl
      have c512 : (512 : Int64).toInt = 512 := rfl
      rw [c256] at h1; rw [c512] at h2; omega
  simp [hc, pure, Except.pure]

theorem is_valid_rsa_modulus_2048_requires_msb (n_be : Array UInt8)
    (hge : 256 ≤ n_be.size) (hle : n_be.size ≤ 512) :
    is_valid_rsa_modulus_2048 n_be = .ok ((n_be[0] &&& 0x80) != 0) := by
  unfold is_valid_rsa_modulus_2048
  have h1 : Hiss.len n_be ≥ 256 := by
    rw [ge_iff_le, Int64.le_iff_toInt_le, Hiss.int64_len_toInt n_be (by omega)]
    have c256 : (256 : Int64).toInt = 256 := rfl; rw [c256]; omega
  have h2 : Hiss.len n_be ≤ 512 := by
    rw [Int64.le_iff_toInt_le, Hiss.int64_len_toInt n_be (by omega)]
    have c512 : (512 : Int64).toInt = 512 := rfl; rw [c512]; omega
  have hg0 : Hiss.get n_be 0 = .ok n_be[0] :=
    Hiss.get_of_bounds n_be 0 (by decide) (by change 0 < n_be.size; omega)
  simp [h1, h2, hg0, Hiss.bind_ok, pure, Except.pure]

theorem validate_sign_params_timestamps_iff (p : SignatureParams) :
    validate_sign_params_timestamps p = true ↔
      p.created ≥ 0 ∧ p.expires ≥ 0 ∧ p.max_age_sec ≥ 0 ∧
      (p.created > 0 → p.expires > 0 → p.created < p.expires) := by
  unfold validate_sign_params_timestamps
  simp only [Id.run, pure, Pure.pure]
  by_cases h1 : p.created ≥ 0 <;> by_cases h2 : p.expires ≥ 0 <;> by_cases h3 : p.max_age_sec ≥ 0 <;>
  by_cases h4 : p.created > 0 <;> by_cases h5 : p.expires > 0 <;> by_cases h6 : p.created < p.expires <;>
  simp [h1, h2, h3, h4, h5, h6]

end WingProofs.HttpSigInternalProps

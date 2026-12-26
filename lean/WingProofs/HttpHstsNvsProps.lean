-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import Hiss
import WingProofs.Gen.HttpHstsNvs

namespace WingProofs.HttpHstsNvsProps

open WingProofs.Gen.HttpHstsNvs

theorem accumulate_hsts_digit_exact_clamp (acc digit : Int64)
    (hacc : 0 ≤ acc.toInt) (hd0 : 0 ≤ digit.toInt) (hd9 : digit.toInt ≤ 9) :
    (accumulate_hsts_digit acc digit).toInt = min (acc.toInt * 10 + digit.toInt) (2 ^ 63 - 1) := by
  unfold accumulate_hsts_digit HSTS_MAX_AGE_DIV10 HSTS_MAX_AGE_CLAMP
  simp only [Id.run, pure, Pure.pure]
  have hacc_lt : acc.toInt < 2 ^ 63 := by
    have := Int64.toInt_lt acc; omega
  have hdiv : (922337203685477580 : Int64).toInt = 922337203685477580 := rfl
  have hclamp : (9223372036854775807 : Int64).toInt = 2 ^ 63 - 1 := rfl
  have h7 : (7 : Int64).toInt = 7 := rfl
  have h10 : (10 : Int64).toInt = 10 := rfl
  by_cases hovf : acc.toInt * 10 + digit.toInt ≥ 2 ^ 63 - 1
  · by_cases hgt : acc > 922337203685477580
    · simp only [hgt, decide_true, Bool.true_or, ite_true, hclamp]; omega
    · have hle : acc.toInt ≤ 922337203685477580 := by
        have := mt Int64.lt_iff_toInt_lt.mpr hgt; rw [hdiv] at this; omega
      have heq_i : acc.toInt = 922337203685477580 := by omega
      have heq : acc = 922337203685477580 := Int64.toInt_inj.mp (by rw [heq_i, hdiv])
      have hge7 : digit ≥ 7 := by rw [ge_iff_le, Int64.le_iff_toInt_le, h7]; omega
      simp only [heq, beq_self_eq_true, Bool.true_and, hge7, decide_true, Bool.or_true, ite_true,
        hclamp]; omega
  · have hng : ¬(acc > 922337203685477580) := by
      rw [gt_iff_lt, Int64.lt_iff_toInt_lt, hdiv]; omega
    have hnot_eq7 : ¬(acc = 922337203685477580 ∧ digit ≥ 7) := by
      intro ⟨heq, hge7⟩
      have h1 := congrArg Int64.toInt heq
      have h2 := Int64.le_iff_toInt_le.mp hge7
      rw [hdiv] at h1; rw [h7] at h2; omega
    have hcond : ((acc == 922337203685477580) && (digit >= 7)) = false := by
      cases h : ((acc == 922337203685477580) && (digit >= 7))
      · rfl
      · exfalso
        simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at h
        exact hnot_eq7 h
    simp only [hng, decide_false, Bool.false_or, hcond, Bool.false_eq_true, ite_false]
    have hmul : (acc * 10).toInt = acc.toInt * 10 := by
      rw [Int64.toInt_mul, h10]
      exact Int.bmod_eq_of_le (by omega) (by omega)
    have hadd : (acc * 10 + digit).toInt = acc.toInt * 10 + digit.toInt := by
      rw [Int64.toInt_add, hmul]
      exact Int.bmod_eq_of_le (by omega) (by omega)
    rw [hadd]; omega

theorem parse_hsts_digits_empty_false :
    parse_hsts_digits #[] = (0, false) := by
  decide

theorem parse_hsts_max_age_empty_false :
    parse_hsts_max_age #[] = .ok (0, false) := by
  decide

theorem parse_hsts_max_age_unclosed_quote_false (val : Array UInt8)
    (h1 : val.size = 1 ∨ val.size = 2) (hq : val[0]'(by omega) = 34) :
    parse_hsts_max_age val = .ok (0, false) := by
  unfold parse_hsts_max_age
  have hpos : Hiss.len val > 0 := by
    rw [gt_iff_lt, Int64.lt_iff_toInt_lt, Hiss.int64_len_toInt val (by omega)]
    have h0 : (0 : Int64).toInt = 0 := rfl; rw [h0]; omega
  have hg0 : Hiss.get val 0 = .ok 34 := by
    rw [Hiss.get_of_bounds val 0 (by decide) (by change 0 < val.size; omega)]
    exact congrArg Except.ok hq
  have hlt3 : ¬(Hiss.len val ≥ 3) := by
    rw [ge_iff_le, Int64.le_iff_toInt_le, Hiss.int64_len_toInt val (by omega)]
    have h3 : (3 : Int64).toInt = 3 := rfl; rw [h3]; omega
  simp [hpos, hg0, hlt3, Hiss.bind_ok, pure, Except.pure]

set_option maxRecDepth 4096 in
theorem parse_hsts_digits_vectors :
    parse_hsts_digits #[51, 49, 53, 51, 54, 48, 48, 48] = (31536000, true) ∧
    parse_hsts_digits #[57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57] =
      (HSTS_MAX_AGE_CLAMP, true) ∧
    parse_hsts_digits #[45, 49] = (0, false) := by
  decide

theorem is_localhost_hsts_exempt_short_false (clean : Array UInt8) (hshort : clean.size < 9) :
    is_localhost_hsts_exempt clean = .ok false := by
  unfold is_localhost_hsts_exempt eq_ascii_fold ends_with_fold
  have hne9 : (Hiss.len clean == Hiss.len (#[108, 111, 99, 97, 108, 104, 111, 115, 116] : Array UInt8)) = false := by
    apply beq_false_of_ne; intro heq
    have h1 := congrArg Int64.toInt heq
    rw [Hiss.int64_len_toInt clean (by omega)] at h1
    have h9 : (Hiss.len (#[108, 111, 99, 97, 108, 104, 111, 115, 116] : Array UInt8)).toInt = 9 := rfl
    rw [h9] at h1; omega
  have hlt10 : ¬(Hiss.len clean ≥ Hiss.len (#[46, 108, 111, 99, 97, 108, 104, 111, 115, 116] : Array UInt8)) := by
    rw [ge_iff_le, Int64.le_iff_toInt_le, Hiss.int64_len_toInt clean (by omega)]
    have h10 : (Hiss.len (#[46, 108, 111, 99, 97, 108, 104, 111, 115, 116] : Array UInt8)).toInt = 10 := rfl
    rw [h10]; omega
  simp only [hne9, Bool.not_false, ite_true, hlt10, decide_false, Hiss.bind_ok, pure, Except.pure,
    Bool.false_eq_true, ite_false]

theorem is_localhost_hsts_exempt_exact_localhost :
    is_localhost_hsts_exempt #[108, 111, 99, 97, 108, 104, 111, 115, 116] = .ok true := by
  unfold is_localhost_hsts_exempt eq_ascii_fold
  simp only [beq_self_eq_true, Bool.not_true, Bool.false_eq_true, ite_false, Bool.or_true,
    ite_true, Hiss.bind_ok, pure, Except.pure]

theorem try_decode_nvs_pct_octet_oob_transactional (raw : Array UInt8) (i : Int64)
    (hoob : ¬((i ≥ 0) ∧ (i < Hiss.len raw))) :
    try_decode_nvs_pct_octet raw i = .ok (37, i) := by
  unfold try_decode_nvs_pct_octet
  have hc : ((i >= 0) && (i < Hiss.len raw)) = false := by
    cases h : ((i >= 0) && (i < Hiss.len raw))
    · rfl
    · exfalso; simp only [Bool.and_eq_true, decide_eq_true_eq] at h; exact hoob h
  simp [hc, pure, Except.pure]

theorem try_decode_nvs_pct_octet_truncated_advances_one (raw : Array UInt8) (i : Int64)
    (hge : i ≥ 0) (hlt : i < Hiss.len raw) (htrunc : ¬(i + 3 ≤ Hiss.len raw)) :
    try_decode_nvs_pct_octet raw i = .ok (37, i + 1) := by
  unfold try_decode_nvs_pct_octet
  simp [hge, hlt, htrunc, pure, Except.pure]

#guard try_decode_nvs_pct_octet #[37, 50, 48] 0 == .ok (0x20, 3)
#guard try_decode_nvs_pct_octet #[37, 50, 70] 0 == .ok (0x2F, 3)
#guard try_decode_nvs_pct_octet #[37, 90, 90] 0 == .ok (37, 1)
#guard try_decode_nvs_pct_octet #[37, 50] 0 == .ok (37, 1)
#guard is_localhost_hsts_exempt #[101, 120, 97, 109, 112, 108, 101] == .ok false

#guard parse_hsts_max_age #[34, 51, 49, 53, 51, 54, 48, 48, 48, 34] == .ok (31536000, true)
#guard is_localhost_hsts_exempt #[97, 46, 108, 111, 99, 97, 108, 104, 111, 115, 116] == .ok true
#guard is_subdomain_of #[97, 46, 101, 120, 46, 99, 111, 109] #[101, 120, 46, 99, 111, 109] == .ok true
#guard is_subdomain_of #[97, 101, 120, 46, 99, 111, 109] #[101, 120, 46, 99, 111, 109] == .ok false

end WingProofs.HttpHstsNvsProps

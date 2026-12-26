-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import Hiss
import WingProofs.Gen.H3Internal

namespace WingProofs.H3InternalProps

open WingProofs.Gen.H3Internal

private theorem forIn_list_vchar (xs : List UInt8) :
    ForIn.forIn (m := Id) xs ((none : Option Bool), ()) (fun b _ =>
      if !is_ascii_vchar b then pure (ForInStep.done (some false, ()))
      else pure (ForInStep.yield (none, ()))) =
    pure (if xs.any (fun b => !is_ascii_vchar b) then some false else none, ()) := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    cases h : is_ascii_vchar x
    · simp only [List.forIn_cons, List.any_cons, h, Bool.not_false, ite_true, Bool.true_or]; rfl
    · simp only [List.forIn_cons, List.any_cons, h, Bool.not_true, Bool.false_eq_true, ite_false,
        Bool.false_or]
      exact ih

theorem is_valid_ascii_origin_iff (entry : Array UInt8) (hlen : entry.size < 2 ^ 63) :
    is_valid_ascii_origin entry = true ↔
      entry.size > 0 ∧ entry.toList.any (fun b => !is_ascii_vchar b) = false := by
  unfold is_valid_ascii_origin
  by_cases hpos : 0 < entry.size
  · have hgt : Hiss.len entry > 0 := by
      rw [gt_iff_lt, Int64.lt_iff_toInt_lt, Hiss.int64_len_toInt entry hlen]
      have h0 : (0 : Int64).toInt = 0 := rfl; rw [h0]; omega
    simp only [hgt, decide_true, Bool.not_true, Bool.false_eq_true, ite_false]
    rw [← Array.forIn_toList, forIn_list_vchar]
    cases entry.toList.any (fun b => !is_ascii_vchar b) <;>
      simp [hpos, Id.run, pure, Pure.pure, Bind.bind]
  · have hng : ¬(Hiss.len entry > 0) := by
      rw [gt_iff_lt, Int64.lt_iff_toInt_lt, Hiss.int64_len_toInt entry hlen]
      have h0 : (0 : Int64).toInt = 0 := rfl; rw [h0]; omega
    simp [hng, hpos, Id.run, pure, Pure.pure]

theorem qpack_entry_cost_rfc9204 (nlen vlen : UInt64) :
    qpack_entry_cost nlen vlen = nlen + vlen + 32 := by
  unfold qpack_entry_cost QPACK_ENTRY_OVERHEAD
  simp [Id.run, pure, Pure.pure]

theorem is_qpack_token_char_forbids_uppercase (c : UInt8) (hu : 65 ≤ c ∧ c ≤ 90) :
    is_qpack_token_char c = false := by
  have hall : ∀ b : UInt8, 65 ≤ b → b ≤ 90 → is_qpack_token_char b = false := by decide
  exact hall c hu.1 hu.2

theorem is_qpack_token_char_allows_lower_and_digit (c : UInt8)
    (hok : (97 ≤ c ∧ c ≤ 122) ∨ (48 ≤ c ∧ c ≤ 57)) :
    is_qpack_token_char c = true := by
  have hall : ∀ b : UInt8, ((97 ≤ b ∧ b ≤ 122) ∨ (48 ≤ b ∧ b ≤ 57)) → is_qpack_token_char b = true := by
    decide
  exact hall c hok

theorem record_dynamic_abs_used_spec (abs_idx cur : UInt64) (used : Bool) :
    let (m', u') := record_dynamic_abs_used abs_idx cur used
    u' = true ∧ abs_idx ≤ m' ∧ (used = true → cur ≤ m') := by
  unfold record_dynamic_abs_used
  simp only [Id.run, pure, Pure.pure]
  cases used
  · simp
  · simp only [Bool.not_true, Bool.false_or]
    by_cases hgt : abs_idx > cur
    · simp only [hgt, decide_true, ite_true, UInt64.le_refl, true_and]
      intro _
      rw [UInt64.le_iff_toNat_le]
      have := UInt64.lt_iff_toNat_lt.mp hgt; omega
    · simp only [hgt, decide_false, Bool.false_eq_true, ite_false, true_and]
      refine ⟨?_, fun _ => UInt64.le_refl _⟩
      rw [UInt64.le_iff_toNat_le]
      have := mt UInt64.lt_iff_toNat_lt.mpr hgt; omega

theorem has_ctl_chars_rejects_crlf_del_allows_htab :
    has_ctl_chars #[0x0D] = true ∧
    has_ctl_chars #[0x0A] = true ∧
    has_ctl_chars #[0x00] = true ∧
    has_ctl_chars #[0x7F] = true ∧
    has_ctl_chars #[0x09, 0x20, 0x41] = false := by
  decide

theorem is_forbidden_connection_header_unmatched_len_false (name val : Array UInt8)
    (hlen : name.size < 2 ^ 63)
    (hsz : name.size ≠ 2 ∧ name.size ≠ 7 ∧ name.size ≠ 10 ∧ name.size ≠ 16 ∧ name.size ≠ 17) :
    is_forbidden_connection_header name val = .ok false := by
  unfold is_forbidden_connection_header is_connection_specific_header eq_ascii_fold
  have hl := Hiss.int64_len_toInt name hlen
  have hne : ∀ k : Int64, name.size ≠ k.toInt.toNat → 0 ≤ k.toInt →
      (Hiss.len name == k) = false := fun k hnk hk => by
    apply beq_false_of_ne; intro heq
    have := congrArg Int64.toInt heq
    rw [hl] at this; omega
  have h2 := hne 2 (by change name.size ≠ 2; exact hsz.1) (by decide)
  have h7 := hne 7 (by change name.size ≠ 7; exact hsz.2.1) (by decide)
  have h10 := hne 10 (by change name.size ≠ 10; exact hsz.2.2.1) (by decide)
  have h16 := hne 16 (by change name.size ≠ 16; exact hsz.2.2.2.1) (by decide)
  have h17 := hne 17 (by change name.size ≠ 17; exact hsz.2.2.2.2) (by decide)
  simp only [h2, h7, h10, h16, h17,
    show Hiss.len (#[116, 101] : Array UInt8) = 2 from rfl,
    Bool.not_false, Bool.false_eq_true, ite_true, ite_false, Hiss.bind_ok, pure, Except.pure]

#guard is_forbidden_connection_header #[117, 112, 103, 114, 97, 100, 101] #[] == .ok true
#guard is_forbidden_connection_header #[99, 111, 110, 110, 101, 99, 116, 105, 111, 110] #[] == .ok true
#guard is_forbidden_connection_header #[116, 101] #[116, 114, 97, 105, 108, 101, 114, 115] == .ok false
#guard is_forbidden_connection_header #[116, 101] #[103, 122, 105, 112] == .ok true
#guard is_forbidden_connection_header #[104, 111, 115, 116] #[101, 120] == .ok false

#guard is_forbidden_connection_header #[107, 101, 101, 112, 45, 97, 108, 105, 118, 101] #[] == .ok true

theorem is_valid_http_method_token_oversize_false (val : Array UInt8)
    (hoob : val.size = 0 ∨ val.size > 16) (hlen : val.size < 2 ^ 63) :
    is_valid_http_method_token val = .ok false := by
  unfold is_valid_http_method_token
  have hc : ((Hiss.len val > 0) && (Hiss.len val <= 16)) = false := by
    cases h : ((Hiss.len val > 0) && (Hiss.len val <= 16))
    · rfl
    · exfalso
      simp only [Bool.and_eq_true, decide_eq_true_eq] at h
      have h1 := Int64.lt_iff_toInt_lt.mp h.1
      have h2 := Int64.le_iff_toInt_le.mp h.2
      rw [Hiss.int64_len_toInt val hlen] at h1 h2
      have c0 : (0 : Int64).toInt = 0 := rfl
      have c16 : (16 : Int64).toInt = 16 := rfl
      rw [c0] at h1; rw [c16] at h2; omega
  simp [hc, pure, Except.pure]

theorem is_valid_uri_scheme_oversize_false (val : Array UInt8)
    (hoob : val.size = 0 ∨ val.size > 16) (hlen : val.size < 2 ^ 63) :
    is_valid_uri_scheme val = .ok false := by
  unfold is_valid_uri_scheme
  have hc : ((Hiss.len val > 0) && (Hiss.len val <= 16)) = false := by
    cases h : ((Hiss.len val > 0) && (Hiss.len val <= 16))
    · rfl
    · exfalso
      simp only [Bool.and_eq_true, decide_eq_true_eq] at h
      have h1 := Int64.lt_iff_toInt_lt.mp h.1
      have h2 := Int64.le_iff_toInt_le.mp h.2
      rw [Hiss.int64_len_toInt val hlen] at h1 h2
      have c0 : (0 : Int64).toInt = 0 := rfl
      have c16 : (16 : Int64).toInt = 16 := rfl
      rw [c0] at h1; rw [c16] at h2; omega
  simp [hc, pure, Except.pure]

end WingProofs.H3InternalProps

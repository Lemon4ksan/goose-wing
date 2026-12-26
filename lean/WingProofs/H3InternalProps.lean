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

theorem qpack_candidate_range_oob_zero (name_len : Int64)
    (hoob : name_len < QPACK_MIN_STATIC_NAME_LEN ∨ name_len > QPACK_MAX_STATIC_NAME_LEN) :
    qpack_candidate_range name_len = .ok (0, 0) := by
  unfold qpack_candidate_range
  have hc : ((name_len >= QPACK_MIN_STATIC_NAME_LEN) && (name_len <= QPACK_MAX_STATIC_NAME_LEN)) = false := by
    cases h : ((name_len >= QPACK_MIN_STATIC_NAME_LEN) && (name_len <= QPACK_MAX_STATIC_NAME_LEN))
    · rfl
    · exfalso
      simp only [Bool.and_eq_true, decide_eq_true_eq] at h
      have h1 := Int64.le_iff_toInt_le.mp h.1
      have h2 := Int64.le_iff_toInt_le.mp h.2
      rcases hoob with hlt | hgt
      · have := Int64.lt_iff_toInt_lt.mp hlt; omega
      · have := Int64.lt_iff_toInt_lt.mp hgt; omega
  simp [hc, pure, Except.pure]

private theorem qpack_buckets_start_le_99 :
    ∀ k : Fin 30,
      (Hiss.shr (QPACK_NAME_BUCKET_OFFSETS[k.val + 3]'(by simp [QPACK_NAME_BUCKET_OFFSETS]; omega)) 8).toNat ≤ 99 := by
  decide

private theorem add_sat_i64_small_nonneg (a b : Int64)
    (ha0 : 0 ≤ a.toInt) (ha : a.toInt ≤ 255) (hb0 : 0 ≤ b.toInt) (hb : b.toInt ≤ 255) :
    (add_sat_i64 a b).toInt = a.toInt + b.toInt := by
  unfold add_sat_i64 sat_mask_u64 ct_select_u64
  simp only [Id.run, pure, Pure.pure, Hiss.cast_i64_u64_eq, Hiss.cast_u64_i64_eq]
  let ua := UInt64.ofBitVec a.toBitVec
  let ub := UInt64.ofBitVec b.toBitVec
  have hau : ua.toNat = a.toInt.toNat := by
    have hto := BitVec.toInt_eq_toNat_bmod a.toBitVec
    have hlt : a.toBitVec.toNat < 2 ^ 64 := a.toBitVec.isLt
    change a.toInt = Int.bmod (a.toBitVec.toNat : Int) (2 ^ 64) at hto
    unfold Int.bmod at hto; dsimp only at hto
    change a.toBitVec.toNat = a.toInt.toNat
    split at hto <;> omega
  have hbu : ub.toNat = b.toInt.toNat := by
    have hto := BitVec.toInt_eq_toNat_bmod b.toBitVec
    have hlt : b.toBitVec.toNat < 2 ^ 64 := b.toBitVec.isLt
    change b.toInt = Int.bmod (b.toBitVec.toNat : Int) (2 ^ 64) at hto
    unfold Int.bmod at hto; dsimp only at hto
    change b.toBitVec.toNat = b.toInt.toNat
    split at hto <;> omega
  have hsum : (ua + ub).toNat = a.toInt.toNat + b.toInt.toNat := by
    rw [UInt64.toNat_add, hau, hbu]; omega
  have hlt63 : (((ua ^^^ (ua + ub)) &&& (ub ^^^ (ua + ub)))).toNat < 2 ^ 63 := by
    have h1 : (ua ^^^ (ua + ub)).toNat < 2 ^ 63 := by
      rw [UInt64.toNat_xor]
      exact Nat.xor_lt_two_pow (n := 63) (x := ua.toNat) (y := (ua + ub).toNat) (by omega) (by omega)
    rw [UInt64.toNat_and]
    exact Nat.lt_of_le_of_lt Nat.and_le_left h1
  have hovf0 : (Hiss.shr ((ua ^^^ (ua + ub)) &&& (ub ^^^ (ua + ub))) 63 &&& 1) = 0 := by
    apply UInt64.toNat_inj.mp
    rw [Hiss.shr_u64_nat_eq, UInt64.toNat_and, UInt64.toNat_shiftRight]
    have h63 : (UInt64.ofNat (63 % 64)).toNat % 64 = 63 := by decide
    rw [h63, Nat.shiftRight_eq_div_pow]
    have hd : (((ua ^^^ (ua + ub)) &&& (ub ^^^ (ua + ub)))).toNat / 2 ^ 63 = 0 := by omega
    rw [hd]; rfl
  change (Int64.ofBitVec ((((ua + ub) &&& ~~~(0 - ((Hiss.shr ((ua ^^^ (ua + ub)) &&& (ub ^^^ (ua + ub))) 63 &&& 1) &&& 1))) |||
    (_ &&& (0 - ((Hiss.shr ((ua ^^^ (ua + ub)) &&& (ub ^^^ (ua + ub))) 63 &&& 1) &&& 1)))).toBitVec)).toInt =
    a.toInt + b.toInt
  rw [hovf0]
  have hm0 : (0 : UInt64) - ((0 : UInt64) &&& 1) = 0 := rfl
  have hnot0 : ~~~(0 : UInt64) = 0xFFFFFFFFFFFFFFFF := rfl
  rw [hm0, hnot0, UInt64.and_zero, UInt64.or_zero]
  have hand : ((ua + ub) &&& 0xFFFFFFFFFFFFFFFF) = ua + ub := by
    apply UInt64.eq_of_toBitVec_eq; rw [UInt64.toBitVec_and]; exact BitVec.and_allOnes
  rw [hand, Int64.toInt, Int64.toBitVec_ofBitVec, BitVec.toInt_eq_toNat_bmod]
  change Int.bmod ((ua + ub).toNat : Int) (2 ^ 64) = a.toInt + b.toInt
  rw [hsum, Int.bmod_eq_of_le (by omega) (by omega)]; omega

theorem qpack_candidate_range_all_in_table (name_len : Int64) :
    ∃ s e, qpack_candidate_range name_len = .ok (s, e) ∧ 0 ≤ s ∧ s ≤ e ∧ e ≤ 99 := by
  by_cases hr : (name_len ≥ QPACK_MIN_STATIC_NAME_LEN) ∧ (name_len ≤ QPACK_MAX_STATIC_NAME_LEN)
  · have h1 := Int64.le_iff_toInt_le.mp hr.1
    have h2 := Int64.le_iff_toInt_le.mp hr.2
    have c3 : QPACK_MIN_STATIC_NAME_LEN.toInt = 3 := rfl
    have c32 : QPACK_MAX_STATIC_NAME_LEN.toInt = 32 := rfl
    rw [c3] at h1; rw [c32] at h2
    let k : Fin 30 := ⟨(name_len.toInt - 3).toNat, by omega⟩
    have hk_idx : name_len.toInt.toNat = k.val + 3 := by dsimp only [k]; omega
    have hsz : QPACK_NAME_BUCKET_OFFSETS.size = 33 := rfl
    have hget : Hiss.get QPACK_NAME_BUCKET_OFFSETS name_len =
        .ok (QPACK_NAME_BUCKET_OFFSETS[k.val + 3]'(by rw [hsz]; omega)) := by
      rw [Hiss.get_of_bounds QPACK_NAME_BUCKET_OFFSETS name_len (by omega) (by rw [hsz]; omega)]
      congr 1; simp only [hk_idx]
    unfold qpack_candidate_range
    simp only [hr.1, hr.2, decide_true, Bool.and_self, Bool.not_true, Bool.false_eq_true, ite_false,
      hget, Hiss.bind_ok, pure, Except.pure]
    let b := QPACK_NAME_BUCKET_OFFSETS[k.val + 3]'(by rw [hsz]; omega)
    let st : Int64 := Hiss.cast (Hiss.shr b 8)
    let dl : Int64 := Hiss.cast (b &&& 0xFF)
    have hst_nat : st.toInt = ((Hiss.shr b 8).toNat : Int) := by
      dsimp only [st]
      change (Int64.ofBitVec (BitVec.ofInt 64 ((Hiss.shr b 8).toNat : Int))).toInt = _
      rw [Int64.toInt, Int64.toBitVec_ofBitVec, BitVec.toInt_ofInt]
      have hlt : (Hiss.shr b 8).toNat < 2 ^ 16 := (Hiss.shr b 8).toBitVec.isLt
      exact Int.bmod_eq_of_le (by omega) (by omega)
    have hdl_nat : dl.toInt = ((b &&& 0xFF).toNat : Int) := by
      dsimp only [dl]
      change (Int64.ofBitVec (BitVec.ofInt 64 ((b &&& 0xFF).toNat : Int))).toInt = _
      rw [Int64.toInt, Int64.toBitVec_ofBitVec, BitVec.toInt_ofInt]
      have hlt : (b &&& 0xFF).toNat < 2 ^ 16 := (b &&& 0xFF).toBitVec.isLt
      exact Int.bmod_eq_of_le (by omega) (by omega)
    have hst_le99 : (Hiss.shr b 8).toNat ≤ 99 := qpack_buckets_start_le_99 k
    have hdl_le255 : (b &&& 0xFF).toNat ≤ 255 := by
      rw [UInt16.toNat_and]; exact Nat.le_trans Nat.and_le_right (by decide)
    have hadd := add_sat_i64_small_nonneg st dl (by omega) (by omega) (by omega) (by omega)
    refine ⟨st, Hiss.min (add_sat_i64 st dl) 99, rfl, ?_, ?_, ?_⟩
    · rw [Int64.le_iff_toInt_le]; change (0 : Int) ≤ st.toInt; omega
    · unfold Hiss.min
      by_cases hlt : (99 : Int64) < add_sat_i64 st dl
      · simp only [hlt, ite_true]
        rw [Int64.le_iff_toInt_le]; change st.toInt ≤ 99; omega
      · simp only [hlt, ite_false]
        rw [Int64.le_iff_toInt_le]; omega
    · unfold Hiss.min
      by_cases hlt : (99 : Int64) < add_sat_i64 st dl
      · simp only [hlt, ite_true]; exact Int64.le_refl _
      · simp only [hlt, ite_false]
        rw [Int64.le_iff_toInt_le]
        have := mt Int64.lt_iff_toInt_lt.mpr hlt; omega
  · have hoob : name_len < QPACK_MIN_STATIC_NAME_LEN ∨ name_len > QPACK_MAX_STATIC_NAME_LEN := by
      by_cases h1 : name_len < QPACK_MIN_STATIC_NAME_LEN
      · exact Or.inl h1
      · right
        have h1' : name_len ≥ QPACK_MIN_STATIC_NAME_LEN := by
          rw [ge_iff_le, Int64.le_iff_toInt_le]
          have := mt Int64.lt_iff_toInt_lt.mpr h1; omega
        have hnot2 : ¬(name_len ≤ QPACK_MAX_STATIC_NAME_LEN) := fun h2 => hr ⟨h1', h2⟩
        rw [gt_iff_lt, Int64.lt_iff_toInt_lt]
        have := mt Int64.le_iff_toInt_le.mpr hnot2; omega
    exact ⟨0, 0, qpack_candidate_range_oob_zero name_len hoob, by decide, by decide, by decide⟩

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

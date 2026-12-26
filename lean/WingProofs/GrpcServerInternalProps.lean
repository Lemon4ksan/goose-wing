-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import Hiss
import WingProofs.Gen.GrpcServerInternal

namespace WingProofs.GrpcServerInternalProps

open WingProofs.Gen.GrpcServerInternal

private def isBadPathSegByte (b : UInt8) : Bool :=
  !(((((b > 0x20) && (b < 0x7F)) && (b != 47)) && (b != 63)) && (b != 35))

private theorem forIn_list_path_seg (xs : List UInt8) :
    ForIn.forIn (m := Id) xs ((none : Option Bool), ()) (fun b _ =>
      if !(((((b > 0x20) && (b < 0x7F)) && (b != 47)) && (b != 63)) && (b != 35)) then
        pure (ForInStep.done (some false, ()))
      else pure (ForInStep.yield (none, ()))) =
    pure (if xs.any isBadPathSegByte then some false else none, ()) := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    unfold isBadPathSegByte
    cases h : !(((((x > 0x20) && (x < 0x7F)) && (x != 47)) && (x != 63)) && (x != 35))
    · simp only [List.forIn_cons, List.any_cons, h, Bool.false_eq_true, ite_false, Bool.false_or]
      exact ih
    · simp only [List.forIn_cons, List.any_cons, h, ite_true, Bool.true_or]; rfl

theorem is_valid_path_segment_iff (seg : Array UInt8) (hlen : seg.size < 2 ^ 63) :
    is_valid_path_segment seg = true ↔
      0 < seg.size ∧ seg.size ≤ 128 ∧ seg.toList.any isBadPathSegByte = false := by
  unfold is_valid_path_segment
  by_cases hr : 0 < seg.size ∧ seg.size ≤ 128
  · have h1 : Hiss.len seg > 0 := by
      rw [gt_iff_lt, Int64.lt_iff_toInt_lt, Hiss.int64_len_toInt seg hlen]
      have h0 : (0 : Int64).toInt = 0 := rfl; rw [h0]; omega
    have h2 : Hiss.len seg ≤ 128 := by
      rw [Int64.le_iff_toInt_le, Hiss.int64_len_toInt seg hlen]
      have h128 : (128 : Int64).toInt = 128 := rfl; rw [h128]; omega
    simp only [h1, h2, decide_true, Bool.and_self, Bool.not_true, Bool.false_eq_true, ite_false]
    rw [← Array.forIn_toList, forIn_list_path_seg]
    cases seg.toList.any isBadPathSegByte <;> simp [hr.1, hr.2, Id.run, pure, Pure.pure, Bind.bind]
  · have hc : ((Hiss.len seg > 0) && (Hiss.len seg <= 128)) = false := by
      cases h : ((Hiss.len seg > 0) && (Hiss.len seg <= 128))
      · rfl
      · exfalso
        simp only [Bool.and_eq_true, decide_eq_true_eq] at h
        have h1 := Int64.lt_iff_toInt_lt.mp h.1
        have h2 := Int64.le_iff_toInt_le.mp h.2
        rw [Hiss.int64_len_toInt seg hlen] at h1 h2
        have h0 : (0 : Int64).toInt = 0 := rfl
        have h128 : (128 : Int64).toInt = 128 := rfl
        rw [h0] at h1; rw [h128] at h2; omega
    simp [hc, Id.run, pure, Pure.pure]
    omega

private theorem u64_msb_iff (x : UInt64) :
    x.toBitVec.getLsbD 63 = decide (2 ^ 63 ≤ x.toNat) := by
  rw [BitVec.getLsbD_eq_getElem?_getD]
  have hlt : x.toNat < 2 ^ 64 := x.toBitVec.isLt
  simp only [BitVec.getElem?_eq_getElem (by omega : 63 < 64), Option.getD_some,
    BitVec.getElem_eq_testBit_toNat, Nat.testBit, Nat.shiftRight_eq_div_pow]
  have hnat : x.toBitVec.toNat = x.toNat := rfl
  rw [hnat]
  by_cases h : 2 ^ 63 ≤ x.toNat
  · have hd : x.toNat / 2 ^ 63 = 1 := by omega
    simp [h, hd]
  · have hd : x.toNat / 2 ^ 63 = 0 := by omega
    simp [h, hd]

private theorem u64_shr63_and1 (x : UInt64) :
    (Hiss.shr x 63) &&& 1 = if x.toBitVec.getLsbD 63 then 1 else 0 := by
  rw [Hiss.shr_u64_nat_eq]
  apply UInt64.toNat_inj.mp
  have hlt : x.toNat < 2 ^ 64 := x.toBitVec.isLt
  have hsh : (x >>> (UInt64.ofNat (63 % 64))).toNat = x.toNat / 2 ^ 63 := by
    rw [UInt64.toNat_shiftRight]
    have h63 : (UInt64.ofNat (63 % 64)).toNat % 64 = 63 := by decide
    rw [h63, Nat.shiftRight_eq_div_pow]
  rw [UInt64.toNat_and, hsh, show (1 : UInt64).toNat = 1 by decide, Nat.and_one_is_mod, u64_msb_iff]
  by_cases h : 2 ^ 63 ≤ x.toNat
  · have hd : x.toNat / 2 ^ 63 = 1 := by omega
    simp [h, hd]
  · have hd : x.toNat / 2 ^ 63 = 0 := by omega
    simp [h, hd]

private theorem u64_sub_toNat_cases (a b : UInt64) :
    (a - b).toNat = if b.toNat ≤ a.toNat then a.toNat - b.toNat else a.toNat + 2 ^ 64 - b.toNat := by
  have ha : a.toNat < 2 ^ 64 := a.toBitVec.isLt
  have hb : b.toNat < 2 ^ 64 := b.toBitVec.isLt
  change (a.toBitVec - b.toBitVec).toNat = _
  rw [BitVec.toNat_sub]
  have ha' : a.toBitVec.toNat = a.toNat := rfl
  have hb' : b.toBitVec.toNat = b.toNat := rfl
  rw [ha', hb']
  by_cases h : b.toNat ≤ a.toNat
  · simp only [h, ite_true]
    by_cases hb0 : b.toNat = 0
    · rw [hb0]; omega
    · omega
  · simp only [h, ite_false]; omega

private theorem ct_lt_u64_spec (a b : UInt64) :
    ct_lt_u64 a b = if a.toNat < b.toNat then 1 else 0 := by
  unfold ct_lt_u64
  simp only [Id.run, pure, Pure.pure]
  rw [u64_shr63_and1]
  have hget : (((~~~a) &&& b) ||| (((~~~a) ^^^ b) &&& (a - b))).toBitVec.getLsbD 63 =
      ((!(a.toBitVec.getLsbD 63) && b.toBitVec.getLsbD 63) ||
       ((xor (!(a.toBitVec.getLsbD 63)) (b.toBitVec.getLsbD 63)) && (a - b).toBitVec.getLsbD 63)) := by
    simp [UInt64.toBitVec_or, UInt64.toBitVec_and, UInt64.toBitVec_xor, UInt64.toBitVec_not]
  rw [hget, u64_msb_iff a, u64_msb_iff b, u64_msb_iff (a - b)]
  have ha : a.toNat < 2 ^ 64 := a.toBitVec.isLt
  have hb : b.toNat < 2 ^ 64 := b.toBitVec.isLt
  have hsub := u64_sub_toNat_cases a b
  by_cases h1 : 2 ^ 63 ≤ a.toNat <;> by_cases h2 : 2 ^ 63 ≤ b.toNat <;> by_cases hab : a.toNat < b.toNat
  · have hns : ¬ (b.toNat ≤ a.toNat) := by omega
    rw [hsub]; simp only [hns, ite_false]
    have hge : 2 ^ 63 ≤ a.toNat + 2 ^ 64 - b.toNat := by omega
    simp [h1, h2, hab, hge]
  · have hs : b.toNat ≤ a.toNat := by omega
    rw [hsub]; simp only [hs, ite_true]
    have hlt : ¬ (2 ^ 63 ≤ a.toNat - b.toNat) := by omega
    simp [h1, h2, hab, hlt]
  · omega
  · simp [h1, h2, hab]
  · simp [h1, h2, hab]
  · omega
  · have hns : ¬ (b.toNat ≤ a.toNat) := by omega
    rw [hsub]; simp only [hns, ite_false]
    have hge : 2 ^ 63 ≤ a.toNat + 2 ^ 64 - b.toNat := by omega
    simp [h1, h2, hab, hge]
  · have hs : b.toNat ≤ a.toNat := by omega
    rw [hsub]; simp only [hs, ite_true]
    have hlt : ¬ (2 ^ 63 ≤ a.toNat - b.toNat) := by omega
    simp [h1, h2, hab, hlt]

private theorem add_sat_u64_toNat (a b : UInt64) :
    (add_sat_u64 a b).toNat = min (a.toNat + b.toNat) (2 ^ 64 - 1) := by
  unfold add_sat_u64 sat_mask_u64
  simp only [Id.run, pure, Pure.pure]
  have ha : a.toNat < 2 ^ 64 := a.toBitVec.isLt
  have hb : b.toNat < 2 ^ 64 := b.toBitVec.isLt
  rw [ct_lt_u64_spec]
  by_cases hovf : a.toNat + b.toNat ≥ 2 ^ 64
  · have hsum : (a + b).toNat = a.toNat + b.toNat - 2 ^ 64 := by
      rw [UInt64.toNat_add]; omega
    have hlt : (a + b).toNat < a.toNat := by omega
    simp only [hlt, ite_true]
    have hm : ((0 : UInt64) - ((1 : UInt64) &&& 1)) = 0xFFFFFFFFFFFFFFFF := rfl
    rw [hm]
    have hor : ((a + b) ||| 0xFFFFFFFFFFFFFFFF) = 0xFFFFFFFFFFFFFFFF := by
      apply UInt64.eq_of_toBitVec_eq; rw [UInt64.toBitVec_or]; exact BitVec.or_allOnes
    rw [hor]
    change 2 ^ 64 - 1 = min (a.toNat + b.toNat) (2 ^ 64 - 1); omega
  · have hsum : (a + b).toNat = a.toNat + b.toNat := by
      rw [UInt64.toNat_add]; omega
    have hlt : ¬((a + b).toNat < a.toNat) := by omega
    simp only [hlt, ite_false]
    have hm : ((0 : UInt64) - ((0 : UInt64) &&& 1)) = 0 := rfl
    rw [hm, UInt64.or_zero, hsum]; omega

theorem compute_safe_deadline_zero_base (ms : UInt64) :
    compute_safe_deadline 0 ms = 0 := by
  unfold compute_safe_deadline
  have h0 : ¬((0 : UInt64) > 0) := by decide
  simp [h0, Id.run, pure, Pure.pure]

theorem compute_safe_deadline_zero_ms_nonzero (base_ns : UInt64) (hpos : base_ns > 0) :
    compute_safe_deadline base_ns 0 = if base_ns > 1 then sub_sat_u64 base_ns 1 else 1 := by
  unfold compute_safe_deadline
  simp [hpos, Id.run, pure, Pure.pure]

theorem compute_safe_deadline_pos_ge_base (base_ns ms : UInt64)
    (hb : base_ns > 0) (hm : ms ≠ 0) :
    base_ns ≤ compute_safe_deadline base_ns ms := by
  unfold compute_safe_deadline
  simp only [Id.run, pure, Pure.pure, hb, decide_true, Bool.not_true, Bool.false_eq_true, ite_false,
    beq_false_of_ne hm]
  rw [UInt64.le_iff_toNat_le, add_sat_u64_toNat]
  have hlt : base_ns.toNat < 2 ^ 64 := base_ns.toBitVec.isLt
  omega

theorem is_reserved_header_colon_prefix_true (n : Array UInt8)
    (hpos : 0 < n.size) (hlen : n.size < 2 ^ 63) (h0 : n[0] = 58) :
    is_reserved_header n = .ok true := by
  unfold is_reserved_header starts_with_fold eq_ascii_fold
  have hge1 : Hiss.len n ≥ Hiss.len (#[58] : Array UInt8) := by
    rw [ge_iff_le, Int64.le_iff_toInt_le, Hiss.int64_len_toInt n hlen]
    have h1 : (Hiss.len (#[58] : Array UInt8)).toInt = 1 := rfl; rw [h1]; omega
  have hslice : Hiss.slice n 0 (Hiss.len (#[58] : Array UInt8)) = .ok #[58] := by
    have hlen1 : Hiss.len (#[58] : Array UInt8) = 1 := rfl
    rw [hlen1, Hiss.slice_of_bounds n 0 1 (by decide) (by decide) (by change 1 ≤ n.size; omega)]
    congr 1
    apply Array.ext
    · simp only [Array.size_extract]; change min 1 n.size - 0 = 1; omega
    · intro i hi1 hi2
      have hi0 : i = 0 := by simp at hi2; omega
      subst hi0
      simp [h0]
  simp only [hge1, decide_true, Bool.not_true, Bool.false_eq_true, ite_false, hslice,
    beq_self_eq_true, Bool.or_true, ite_true, Hiss.bind_ok, pure, Except.pure]

theorem is_valid_bin_segment_empty_true :
    is_valid_bin_segment #[] = .ok true := by
  decide

theorem is_valid_bin_segment_mod4_eq1_false (seg : Array UInt8)
    (hmod : seg.size % 4 = 1) (hlen : seg.size < 2 ^ 63) :
    is_valid_bin_segment seg = .ok false := by
  unfold is_valid_bin_segment
  have hne0 : (Hiss.len seg == 0) = false := by
    apply beq_false_of_ne; intro heq
    have h1 := congrArg Int64.toInt heq
    rw [Hiss.int64_len_toInt seg hlen] at h1
    have h0 : (0 : Int64).toInt = 0 := rfl; rw [h0] at h1; omega
  have hrem1 : (Hiss.len seg &&& 3) = 1 := by
    apply Int64.toBitVec_inj.mp; apply BitVec.eq_of_toNat_eq
    change (Int64.ofNat seg.size).toBitVec.toNat &&& (3 : Int64).toBitVec.toNat = (1 : Int64).toBitVec.toNat
    have hlen_nat : (Int64.ofNat seg.size).toBitVec.toNat = seg.size := by
      change seg.size % 2 ^ 64 = seg.size; omega
    have h3 : (3 : Int64).toBitVec.toNat = 3 := rfl
    have h1 : (1 : Int64).toBitVec.toNat = 1 := rfl
    rw [hlen_nat, h3, h1, show (3 : Nat) = 2 ^ 2 - 1 from rfl, Nat.and_two_pow_sub_one_eq_mod]
    exact hmod
  simp [hne0, hrem1, pure, Except.pure]

theorem is_valid_bin_segment_rfc4648_vectors :
    is_valid_bin_segment #[65, 65, 65, 65] = .ok true ∧
    is_valid_bin_segment #[65, 65, 61, 61] = .ok true ∧
    is_valid_bin_segment #[65, 66, 61, 61] = .ok false ∧
    is_valid_bin_segment #[65] = .ok false := by
  decide

theorem calc_grpc_gzip_limit_bounds (comp_len : Int64) (max_msg : UInt32) :
    (max_msg = 0 → 65536 ≤ calc_grpc_gzip_limit comp_len max_msg) ∧
    (max_msg ≠ 0 → calc_grpc_gzip_limit comp_len max_msg ≤ (Hiss.cast max_msg : Int64)) := by
  constructor
  · intro h0; subst h0
    unfold calc_grpc_gzip_limit Hiss.max
    have hng : ¬((Hiss.cast (0 : UInt32) : Int64) > 0) := by decide
    simp only [Id.run, pure, Pure.pure, hng, ite_false]
    by_cases hlt : (65536 : Int64) < mul_sat_i64 comp_len 100
    · simp only [hlt, ite_true]
      rw [Int64.le_iff_toInt_le]
      have := Int64.lt_iff_toInt_lt.mp hlt; omega
    · simp only [hlt, ite_false]; exact Int64.le_refl _
  · intro hnz
    unfold calc_grpc_gzip_limit
    have hgt : (Hiss.cast max_msg : Int64) > 0 := by
      rw [gt_iff_lt, Int64.lt_iff_toInt_lt]
      have hpos : 0 < max_msg.toNat := by
        cases Nat.eq_zero_or_pos max_msg.toNat with
        | inl hz =>
          exfalso; apply hnz
          exact UInt32.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq hz)
        | inr hp => exact hp
      have hlt32 : max_msg.toNat < 2 ^ 32 := max_msg.toBitVec.isLt
      have hci : (Hiss.cast max_msg : Int64).toInt = (max_msg.toNat : Int) := by
        change (Int64.ofBitVec (BitVec.ofInt 64 (max_msg.toNat : Int))).toInt = _
        rw [Int64.toInt, Int64.toBitVec_ofBitVec, BitVec.toInt_ofInt]
        exact Int.bmod_eq_of_le (by omega) (by omega)
      have h0 : (0 : Int64).toInt = 0 := rfl
      rw [h0, hci]; omega
    simp only [Id.run, pure, Pure.pure, hgt, ite_true]
    unfold Hiss.min
    by_cases hlt : Hiss.max 65536 (mul_sat_i64 comp_len 100) < (Hiss.cast max_msg : Int64)
    · simp only [hlt, ite_true]
      rw [Int64.le_iff_toInt_le]
      have := Int64.lt_iff_toInt_lt.mp hlt; omega
    · simp only [hlt, ite_false]; exact Int64.le_refl _

#guard is_reserved_header #[116, 101] == .ok true
#guard is_reserved_header #[104, 111, 115, 116] == .ok true
#guard is_reserved_header #[120, 45, 99, 117, 115, 116, 111, 109] == .ok false
#guard is_supported_encoding #[] == .ok true
#guard is_supported_encoding #[105, 100, 101, 110, 116, 105, 116, 121] == .ok true
#guard is_supported_encoding #[103, 122, 105, 112] == .ok true
#guard is_supported_encoding #[98, 114] == .ok false

end WingProofs.GrpcServerInternalProps

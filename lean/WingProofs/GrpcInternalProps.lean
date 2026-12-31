-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import Hiss
import WingProofs.Gen.GrpcInternal

namespace WingProofs.GrpcInternalProps

open WingProofs.Gen.GrpcInternal

private def isBadPathSegByte (b : UInt8) : Bool :=
  !(((((((b > 0x20) && (b < 0x7F)) && (b != 47)) && (b != 63)) && (b != 35)) && (b != 92)) && (b != 37))

private theorem foldl_path_seg (xs : List UInt8) (hnd hbad : Bool) :
    List.foldl (fun a b => (a.fst || (b != 46),
      a.snd || !(((((((b > 0x20) && (b < 0x7F)) && (b != 47)) && (b != 63)) && (b != 35)) && (b != 92)) && (b != 37))))
      (hnd, hbad) xs =
    (hnd || xs.any (fun b => b != 46), hbad || xs.any isBadPathSegByte) := by
  induction xs generalizing hnd hbad with
  | nil => simp [List.any_nil]
  | cons x xs ih =>
    simp only [List.foldl_cons, List.any_cons]
    unfold isBadPathSegByte
    rw [ih (hnd || (x != 46))
      (hbad || !(((((((x > 0x20) && (x < 0x7F)) && (x != 47)) && (x != 63)) && (x != 35)) && (x != 92)) && (x != 37)))]
    simp only [Bool.or_assoc]
    rfl

private theorem forIn_path_seg_eq (xs : List UInt8) (hnd hbad : Bool) :
    ForIn.forIn (m := Id) xs (hnd, hbad) (fun b s =>
      pure (ForInStep.yield (s.fst || (b != 46),
        s.snd || !(((((((b > 0x20) && (b < 0x7F)) && (b != 47)) && (b != 63)) && (b != 35)) && (b != 92)) && (b != 37))))) =
    pure (List.foldl (fun a b => (a.fst || (b != 46),
      a.snd || !(((((((b > 0x20) && (b < 0x7F)) && (b != 47)) && (b != 63)) && (b != 35)) && (b != 92)) && (b != 37))))
      (hnd, hbad) xs) := by
  induction xs generalizing hnd hbad with
  | nil => simp [List.foldl]
  | cons x xs ih =>
    simp [List.foldl_cons]

private theorem decide_hiss_len_gt_two (seg : Array UInt8) (hlen : seg.size < 2 ^ 63) :
    decide (Hiss.len seg > 2) = decide (seg.size > 2) := by
  apply decide_eq_decide.mpr
  rw [gt_iff_lt, Int64.lt_iff_toInt_lt, Hiss.int64_len_toInt seg hlen]
  have h2 : (2 : Int64).toInt = 2 := rfl
  rw [h2]; omega

private theorem path_seg_if_iff (a b c : Bool) :
    ((if (!(!a && (b || c))) = true then false else true) = true) ↔
      a = false ∧ (b = true ∨ c = true) := by
  cases a <;> cases b <;> cases c <;> decide

private theorem dot_only_short_iff (xs : List UInt8) (hpos : xs.length > 0) :
    (xs.any (fun b => b != 46) = true ∨ xs.length > 2) ↔
      xs ≠ [46] ∧ xs ≠ [46, 46] := by
  cases xs with
  | nil => simp at hpos
  | cons x xs =>
    by_cases hx : x = 46
    · subst hx
      cases xs with
      | nil => simp
      | cons y ys =>
        by_cases hy : y = 46
        · subst hy
          cases ys with
          | nil => simp
          | cons z zs => simp
        · simp [hy]
    · simp [hx]

theorem is_valid_path_segment_iff (seg : Array UInt8) (hlen : seg.size < 2 ^ 63) :
    is_valid_path_segment seg = true ↔
      0 < seg.size ∧ seg.size ≤ 128 ∧ seg.toList.any isBadPathSegByte = false ∧
      seg.toList ≠ [46] ∧ seg.toList ≠ [46, 46] := by
  unfold is_valid_path_segment
  by_cases hr : 0 < seg.size ∧ seg.size ≤ 128
  · have h1 : Hiss.len seg > 0 := by
      rw [gt_iff_lt, Int64.lt_iff_toInt_lt, Hiss.int64_len_toInt seg hlen]
      have h0 : (0 : Int64).toInt = 0 := rfl; rw [h0]; omega
    have h2 : Hiss.len seg ≤ 128 := by
      rw [Int64.le_iff_toInt_le, Hiss.int64_len_toInt seg hlen]
      have h128 : (128 : Int64).toInt = 128 := rfl; rw [h128]; omega
    simp only [h1, h2, decide_true, Bool.and_self, Bool.not_true, Bool.false_eq_true, ite_false]
    rw [← Array.forIn_toList, forIn_path_seg_eq seg.toList false false,
      foldl_path_seg seg.toList false false]
    simp only [Id.run, pure, Pure.pure, Bind.bind, Bool.false_or]
    have hpos : seg.toList.length > 0 := by simpa using hr.1
    have hlt2 := decide_hiss_len_gt_two seg hlen
    rw [hlt2]
    rw [path_seg_if_iff]
    simp only [decide_eq_true_eq]
    have hdot : (seg.toList.any (fun b => b != 46) = true ∨ seg.size > 2) ↔
        seg.toList ≠ [46] ∧ seg.toList ≠ [46, 46] := by
      simpa using dot_only_short_iff seg.toList hpos
    rw [hdot]
    constructor
    · intro h
      exact ⟨hr.1, hr.2, h.1, h.2.1, h.2.2⟩
    · intro h
      exact ⟨h.2.2.1, h.2.2.2.1, h.2.2.2.2⟩
  · have hc : (decide (Hiss.len seg > 0) && decide (Hiss.len seg <= 128)) = false := by
      cases h : (decide (Hiss.len seg > 0) && decide (Hiss.len seg <= 128))
      · rfl
      · exfalso
        simp only [Bool.and_eq_true, decide_eq_true_eq] at h
        have h1 := Int64.lt_iff_toInt_lt.mp h.1
        have h2 := Int64.le_iff_toInt_le.mp h.2
        rw [Hiss.int64_len_toInt seg hlen] at h1 h2
        have h0 : (0 : Int64).toInt = 0 := rfl
        have h128 : (128 : Int64).toInt = 128 := rfl
        rw [h0] at h1; rw [h128] at h2; omega
    simp only [hc, Bool.not_false, ite_true, Id.run, pure, Pure.pure]
    constructor
    · intro h; cases h
    · intro h; exact absurd ⟨h.1, h.2.1⟩ hr

theorem merge_varint_septet_ignores_continuation_bit (acc : UInt64) (b : UInt8) (shift : UInt64) :
    merge_varint_septet acc (b ||| 0x80) shift = merge_varint_septet acc b shift := by
  unfold merge_varint_septet
  have hm : ((b ||| 0x80) &&& 0x7F) = (b &&& 0x7F) := by
    have hall : ∀ x : UInt8, ((x ||| 0x80) &&& 0x7F) = (x &&& 0x7F) := by decide
    exact hall b
  simp [hm, Id.run, pure, Pure.pure]

theorem is_metadata_key_char_forbids_uppercase_and_ctl (b : UInt8)
    (hbad : (65 ≤ b ∧ b ≤ 90) ∨ b < 0x20 ∨ b ≥ 0x7F) :
    is_metadata_key_char b = false := by
  have hall : ∀ x : UInt8, ((65 ≤ x ∧ x ≤ 90) ∨ x < 0x20 ∨ x ≥ 0x7F) →
      is_metadata_key_char x = false := by
    decide
  exact hall b hbad

theorem is_message_unencoded_forbids_pct_and_ctl (b : UInt8) :
    is_message_unencoded b = true ↔ (0x20 ≤ b ∧ b ≤ 0x7E ∧ b ≠ 37) := by
  have hall : ∀ x : UInt8, is_message_unencoded x = true ↔ (0x20 ≤ x ∧ x ≤ 0x7E ∧ x ≠ 37) := by
    decide
  exact hall b

theorem convert_timeout_unit_spec (num : UInt64) :
    convert_timeout_unit num 72 = .ok (mul_sat_u64 num 3600000, true) ∧
    convert_timeout_unit num 77 = .ok (mul_sat_u64 num 60000, true) ∧
    convert_timeout_unit num 83 = .ok (mul_sat_u64 num 1000, true) ∧
    convert_timeout_unit num 109 = .ok (num, true) := by
  refine ⟨?_, ?_, ?_, ?_⟩ <;> (unfold convert_timeout_unit; simp [pure, Except.pure])

theorem convert_timeout_unit_sub_ms_rounds_up_to_1ms (num : UInt64)
    (hpos : num > 0) (hlt : num < 1000) :
    convert_timeout_unit num 117 = .ok (1, true) ∧
    convert_timeout_unit num 110 = .ok (1, true) := by
  have hlt1m : num < 1000000 := by
    rw [UInt64.lt_iff_toNat_lt]
    have h1 := UInt64.lt_iff_toNat_lt.mp hlt
    have c1000 : (1000 : UInt64).toNat = 1000 := rfl
    have c1m : (1000000 : UInt64).toNat = 1000000 := rfl
    rw [c1000] at h1; rw [c1m]; omega
  have hdiv1000 : Hiss.div num 1000 = .ok (UInt64.ofBitVec (BitVec.ofInt 64 (Int.tdiv (num.toNat : Int) 1000))) := by
    unfold Hiss.div; rfl
  have hmod1000 : Hiss.emod num 1000 = .ok (UInt64.ofBitVec (BitVec.ofInt 64 (Int.emod (num.toNat : Int) 1000))) := by
    unfold Hiss.emod; rfl
  have hdiv1m : Hiss.div num 1000000 = .ok (UInt64.ofBitVec (BitVec.ofInt 64 (Int.tdiv (num.toNat : Int) 1000000))) := by
    unfold Hiss.div; rfl
  have hmod1m : Hiss.emod num 1000000 = .ok (UInt64.ofBitVec (BitVec.ofInt 64 (Int.emod (num.toNat : Int) 1000000))) := by
    unfold Hiss.emod; rfl
  constructor
  · unfold convert_timeout_unit div_rem_u64
    simp [hdiv1000, hmod1000, hpos, hlt, Hiss.bind_ok, pure, Except.pure]
  · unfold convert_timeout_unit div_rem_u64
    simp [hdiv1m, hmod1m, hpos, hlt1m, Hiss.bind_ok, pure, Except.pure]

theorem convert_timeout_unit_unknown_false (num : UInt64) (u : UInt8)
    (hu : u ≠ 72 ∧ u ≠ 77 ∧ u ≠ 83 ∧ u ≠ 109 ∧ u ≠ 117 ∧ u ≠ 110) :
    convert_timeout_unit num u = .ok (0, false) := by
  unfold convert_timeout_unit
  simp [beq_false_of_ne hu.1, beq_false_of_ne hu.2.1, beq_false_of_ne hu.2.2.1,
    beq_false_of_ne hu.2.2.2.1, beq_false_of_ne hu.2.2.2.2.1, beq_false_of_ne hu.2.2.2.2.2,
    pure, Except.pure]

theorem protowire_varint_len_bounds (val : UInt64) :
    ∃ n, protowire_varint_len val = .ok n ∧ 1 ≤ n ∧ n ≤ 10 := by
  unfold protowire_varint_len
  have hne0 : (val ||| 1) ≠ 0 := by
    intro heq
    have hlsb := congrArg (fun x : UInt64 => x.toBitVec.getLsbD 0) heq
    simp [UInt64.toBitVec_or] at hlsb
  have hcb := Hiss.clz_toInt_bounds (val ||| 1)
  have hclt := Hiss.clz_lt_64_of_ne_zero (val ||| 1) hne0
  have h70 : (70 : Int64).toInt = 70 := rfl
  have hsub : (70 - Hiss.clz (val ||| 1)).toInt = 70 - (Hiss.clz (val ||| 1)).toInt := by
    rw [Int64.toInt_sub, h70]
    exact Int.bmod_eq_of_le (by omega) (by omega)
  have hdiv : Hiss.div (70 - Hiss.clz (val ||| 1)) 7 =
      .ok (Int64.ofBitVec (BitVec.ofInt 64 (Int.tdiv (70 - (Hiss.clz (val ||| 1)).toInt) 7))) := by
    unfold Hiss.div
    have h7 : (7 : Int64).toInt = 7 := rfl
    simp only [Hiss.goose_int_toInt_i64, hsub, h7, show ((7 : Int) == 0) = false from rfl,
      show ((7 : Int) == -1) = false from rfl, Bool.and_false, Bool.false_eq_true, ite_false]
    rfl
  rw [hdiv]
  simp only [Hiss.bind_ok, pure, Except.pure]
  let q : Int := Int.tdiv (70 - (Hiss.clz (val ||| 1)).toInt) 7
  have hq_b : 1 ≤ q ∧ q ≤ 10 := by
    dsimp only [q]
    rw [Int.tdiv_eq_ediv_of_nonneg (by omega)]
    omega
  refine ⟨Hiss.cast (Int64.ofBitVec (BitVec.ofInt 64 q)), rfl, ?_, ?_⟩
  · rw [Hiss.cast_i64_u64_eq, UInt64.le_iff_toNat_le]
    change 1 ≤ (BitVec.ofInt 64 q).toNat
    rw [BitVec.toNat_ofInt]
    have hmod : (q % (2 ^ 64 : Nat)).toNat = q.toNat := by omega
    omega
  · rw [Hiss.cast_i64_u64_eq, UInt64.le_iff_toNat_le]
    change (BitVec.ofInt 64 q).toNat ≤ 10
    rw [BitVec.toNat_ofInt]
    omega

theorem protowire_varint_len_tier_vectors :
    protowire_varint_len 0 = .ok 1 ∧
    protowire_varint_len 127 = .ok 1 ∧
    protowire_varint_len 128 = .ok 2 ∧
    protowire_varint_len 16383 = .ok 2 ∧
    protowire_varint_len 16384 = .ok 3 ∧
    protowire_varint_len 0xFFFFFFFFFFFFFFFF = .ok 10 := by
  decide

theorem clamp_utf8_prefix_len_within_limit_eq (s : Array UInt8) (max_b : Int64)
    (hle : Hiss.len s ≤ max_b) :
    clamp_utf8_prefix_len s max_b = .ok (Hiss.len s) := by
  unfold clamp_utf8_prefix_len
  simp only [hle, ite_true, pure, Except.pure]

theorem pb_read_varint_oob_transactional (wire : Array UInt8) (idx : Int64)
    (hoob : ¬(idx ≥ 0 ∧ idx < Hiss.len wire)) :
    pb_read_varint wire idx = .ok (0, false, idx) := by
  unfold pb_read_varint
  have hc : ((idx >= 0) && (idx < Hiss.len wire)) = false := by
    cases h : ((idx >= 0) && (idx < Hiss.len wire))
    · rfl
    · exfalso; simp only [Bool.and_eq_true, decide_eq_true_eq] at h; exact hoob h
  simp [hc, pure, Except.pure]

theorem read_pb_tag_ok_bounds (wire : Array UInt8) (idx idx' : Int64) (fnum wt : UInt32)
    (hok : read_pb_tag wire idx = .ok (fnum, wt, true, idx')) :
    1 ≤ fnum ∧ fnum ≤ PB_MAX_FIELD_NUM ∧ wt ≤ 7 := by
  unfold read_pb_tag at hok
  dsimp only at hok
  cases hp : pb_read_varint wire idx with
  | error e => rw [hp] at hok; simp only [Bind.bind, Except.bind] at hok; cases hok
  | ok r =>
    rcases r with ⟨tag, ok_tag, i1⟩
    rw [hp] at hok; simp only [Hiss.bind_ok] at hok
    cases hc : !((ok_tag && (Hiss.shr tag 3 >= 1)) && (Hiss.shr tag 3 <= (Hiss.cast PB_MAX_FIELD_NUM : UInt64)))
    · simp only [hc, Bool.false_eq_true, ite_false, pure, Except.pure, Except.ok.injEq,
        Prod.mk.injEq] at hok
      rcases hok with ⟨rfl, rfl, _, _⟩
      have ht : ((ok_tag && (Hiss.shr tag 3 >= 1)) && (Hiss.shr tag 3 <= (Hiss.cast PB_MAX_FIELD_NUM : UInt64))) = true := by
        cases h : ((ok_tag && (Hiss.shr tag 3 >= 1)) && (Hiss.shr tag 3 <= (Hiss.cast PB_MAX_FIELD_NUM : UInt64)))
        · rw [h] at hc; cases hc
        · rfl
      simp only [Bool.and_eq_true, decide_eq_true_eq] at ht
      have hge1 := UInt64.le_iff_toNat_le.mp ht.1.2
      have hleM := UInt64.le_iff_toNat_le.mp ht.2
      have hM : (Hiss.cast PB_MAX_FIELD_NUM : UInt64).toNat = 0x1FFFFFFF := rfl
      rw [hM] at hleM
      have h1 : (1 : UInt64).toNat = 1 := rfl
      rw [h1] at hge1
      refine ⟨?_, ?_, ?_⟩
      · rw [Hiss.cast_u64_u32_eq, UInt32.le_iff_toNat_le]
        change 1 ≤ (Hiss.shr tag 3).toNat % 2 ^ 32
        rw [Nat.mod_eq_of_lt (by omega)]; exact hge1
      · rw [Hiss.cast_u64_u32_eq, UInt32.le_iff_toNat_le]
        change (Hiss.shr tag 3).toNat % 2 ^ 32 ≤ 0x1FFFFFFF
        rw [Nat.mod_eq_of_lt (by omega)]; exact hleM
      · rw [Hiss.cast_u64_u32_eq, UInt32.le_iff_toNat_le]
        change (tag &&& 0x07).toNat % 2 ^ 32 ≤ 7
        rw [UInt64.toNat_and]
        have h7 : (0x07 : UInt64).toNat = 7 := rfl
        have hle7 : tag.toNat &&& (0x07 : UInt64).toNat ≤ 7 := by
          rw [h7]; exact Nat.and_le_right
        rw [Nat.mod_eq_of_lt (by omega)]; exact hle7
    · simp only [hc, ite_true, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hok
      exact Bool.noConfusion hok.2.2.1

theorem classify_compress_error_spec (err : CompressError) :
    classify_compress_error err = StatusCode.ResourceExhausted ↔
      err = CompressError.OutputBufferOverflow := by
  cases err <;> decide

#guard is_compressed_grpc_encoding #[103, 122, 105, 112] == .ok true
#guard is_compressed_grpc_encoding #[105, 100, 101, 110, 116, 105, 116, 121] == .ok false
#guard clamp_utf8_prefix_len #[0xE2, 0x82, 0xAC] 2 == .ok 0

end WingProofs.GrpcInternalProps

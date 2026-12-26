-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import Hiss
import WingProofs.Gen.GrpcInternal

namespace WingProofs.GrpcInternalProps

open WingProofs.Gen.GrpcInternal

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

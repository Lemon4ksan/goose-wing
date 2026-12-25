-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.MathCt` (translated from goose-wing/core/math/ct.goose).
import Std.Tactic.BVDecide
import WingProofs.Gen.MathCt

namespace WingProofs.MathCtProps

open Hiss
open WingProofs.Gen.MathCt

private theorem shr_u32_31 (x : UInt32) : Hiss.shr x 31 = x >>> 31 := by
  rw [shr_u32_nat_eq]; rfl

private theorem shr_u64_63 (x : UInt64) : Hiss.shr x 63 = x >>> 63 := by
  rw [shr_u64_nat_eq]; rfl

private theorem shr_i64_63 (x : Int64) :
    Hiss.shr x 63 = Int64.ofBitVec (x.toBitVec.sshiftRight 63) := by
  simpa using shr_i64_nat_eq x 63

-- Concrete ground-truth checks.
#guard ct_is_zero_u32 0 == 1
#guard ct_is_zero_u32 1 == 0
#guard ct_is_zero_u32 0xFFFFFFFF == 0
#guard ct_is_zero_u64 0 == 1
#guard ct_is_zero_u64 0x8000000000000000 == 0
#guard ct_eq_u32 42 42 == 1
#guard ct_eq_u32 42 43 == 0
#guard ct_lt_u32 0 1 == 1
#guard ct_lt_u32 0xFFFFFFFF 0 == 0
#guard ct_lt_u64 0 0xFFFFFFFFFFFFFFFF == 1
#guard ct_lt_u64 0x8000000000000000 0x7FFFFFFFFFFFFFFF == 0
#guard ct_mask_u32 0 == 0
#guard ct_mask_u32 1 == 0xFFFFFFFF
#guard ct_mask_u64 1 == 0xFFFFFFFFFFFFFFFF
#guard ct_min_i64 (-9223372036854775808) 9223372036854775807 == (-9223372036854775808)
#guard ct_max_i64 (-9223372036854775808) 9223372036854775807 == 9223372036854775807
#guard ct_abs_i64 (-9223372036854775808) == (-9223372036854775808)
#guard ct_abs_i64 (-42) == 42
#guard clamp_i64 5 10 20 == 10
#guard clamp_i64 25 10 20 == 20
#guard clamp_i64 15 10 20 == 15

theorem ct_is_zero_u32_spec (x : UInt32) :
    ct_is_zero_u32 x = if x == 0 then 1 else 0 := by
  simp only [ct_is_zero_u32, shr_u32_31, Id.run, pure, Pure.pure]
  bv_decide

theorem ct_is_zero_u64_spec (x : UInt64) :
    ct_is_zero_u64 x = if x == 0 then 1 else 0 := by
  simp only [ct_is_zero_u64, shr_u64_63, Id.run, pure, Pure.pure]
  bv_decide

theorem ct_eq_u32_spec (a b : UInt32) :
    ct_eq_u32 a b = if a == b then 1 else 0 := by
  simp only [ct_eq_u32, shr_u32_31, Id.run, pure, Pure.pure]
  bv_decide

theorem ct_lt_u32_spec (a b : UInt32) :
    ct_lt_u32 a b = if a < b then 1 else 0 := by
  simp only [ct_lt_u32, shr_u32_31, Id.run, pure, Pure.pure]
  bv_decide

theorem ct_lt_u64_spec (a b : UInt64) :
    ct_lt_u64 a b = if a < b then 1 else 0 := by
  simp only [ct_lt_u64, shr_u64_63, Id.run, pure, Pure.pure]
  bv_decide

theorem ct_mask_u32_spec (bit : UInt32) :
    ct_mask_u32 bit = if (bit &&& 1) == 1 then 0xFFFFFFFF else 0 := by
  simp only [ct_mask_u32, id, Id.run, pure, Pure.pure]
  bv_decide

theorem ct_mask_u64_spec (bit : UInt64) :
    ct_mask_u64 bit = if (bit &&& 1) == 1 then 0xFFFFFFFFFFFFFFFF else 0 := by
  simp only [ct_mask_u64, id, Id.run, pure, Pure.pure]
  bv_decide

theorem ct_select_u32_all_ones (t f : UInt32) :
    ct_select_u32 0xFFFFFFFF t f = t := by
  simp only [ct_select_u32, Id.run, pure, Pure.pure]
  bv_decide

theorem ct_select_u32_zero (t f : UInt32) :
    ct_select_u32 0 t f = f := by
  simp only [ct_select_u32, Id.run, pure, Pure.pure]
  bv_decide

theorem ct_select_u64_all_ones (t f : UInt64) :
    ct_select_u64 0xFFFFFFFFFFFFFFFF t f = t := by
  simp only [ct_select_u64, Id.run, pure, Pure.pure]
  bv_decide

theorem ct_select_u64_zero (t f : UInt64) :
    ct_select_u64 0 t f = f := by
  simp only [ct_select_u64, Id.run, pure, Pure.pure]
  bv_decide

theorem ct_min_u64_spec (a b : UInt64) :
    ct_min_u64 a b = if a < b then a else b := by
  simp only [ct_min_u64, ct_mask_u64_spec, ct_lt_u64_spec, ct_select_u64, Id.run, pure, Pure.pure]
  bv_decide

theorem ct_max_u64_spec (a b : UInt64) :
    ct_max_u64 a b = if b < a then a else b := by
  simp only [ct_max_u64, ct_mask_u64_spec, ct_lt_u64_spec, ct_select_u64, Id.run, pure, Pure.pure]
  bv_decide

theorem ct_min_i64_spec (a b : Int64) :
    ct_min_i64 a b = if a < b then a else b := by
  simp only [ct_min_i64, ct_mask_u64_spec, ct_select_u64, shr_i64_63,
    cast_i64_u64_eq, cast_u64_i64_eq, Id.run, pure, Pure.pure]
  bv_decide

theorem ct_max_i64_spec (a b : Int64) :
    ct_max_i64 a b = if b < a then a else b := by
  simp only [ct_max_i64, ct_mask_u64_spec, ct_select_u64, shr_i64_63,
    cast_i64_u64_eq, cast_u64_i64_eq, Id.run, pure, Pure.pure]
  bv_decide

theorem ct_abs_i64_spec (x : Int64) :
    ct_abs_i64 x = if x < 0 then -x else x := by
  simp only [ct_abs_i64, shr_i64_63, cast_i64_u64_eq, cast_u64_i64_eq, Id.run, pure, Pure.pure]
  bv_decide

theorem clamp_i64_bounds (val low high : Int64) (h : low ≤ high) :
    low ≤ clamp_i64 val low high ∧ clamp_i64 val low high ≤ high := by
  simp only [clamp_i64, ct_min_i64_spec, ct_max_i64_spec, Id.run, pure, Pure.pure]
  bv_decide

theorem clamp_i64_spec (val low high : Int64) :
    clamp_i64 val low high =
      if (if low < val then val else low) < high
      then (if low < val then val else low)
      else high := by
  simp only [clamp_i64, ct_min_i64_spec, ct_max_i64_spec, Id.run, pure, Pure.pure]

end WingProofs.MathCtProps

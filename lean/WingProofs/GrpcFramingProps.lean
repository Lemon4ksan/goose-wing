-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Pure-kernel formal proofs over `WingProofs.Gen.GrpcFraming`
-- (translated from goose-wing/grpc/framing.goose, gRPC over HTTP/2 & Protobuf wire format).
import Hiss
import WingProofs.Gen.GrpcFraming

namespace WingProofs.GrpcFramingProps

open Hiss
open WingProofs.Gen.GrpcFraming

theorem decode_lpm_slice_short_fails (wire : Array UInt8) (hshort : wire.size < 5) :
    decode_lpm_slice wire 0 = .ok (#[], false, 0, false) := by
  unfold decode_lpm_slice GRPC_LPM_HEADER_LEN
  have hlen := int64_len_toInt wire (by omega)
  have h0c : (Hiss.cast (0 : UInt32) : Int64) = 0 := by decide
  have h0le : (0 : Int64) ≤ Hiss.len wire := by
    rw [Int64.le_iff_toInt_le, hlen]; change 0 ≤ (wire.size : Int); omega
  have hsl := Hiss.slice_drop_eq wire 0 (by decide) (by change 0 ≤ (wire.size : Int); omega) (by omega)
  have h0n : (0 : Int64).toInt.toNat = 0 := by decide
  have hex : wire.extract 0 wire.size = wire := by simp
  have hlt5 : ¬(Hiss.len wire ≥ (Hiss.cast (5 : UInt32) : Int64)) := by
    intro h
    have := Int64.le_iff_toInt_le.mp h
    rw [hlen] at this
    have h5 : (Hiss.cast (5 : UInt32) : Int64).toInt = 5 := by decide
    rw [h5] at this; omega
  simp only [h0c, h0le, decide_true, Bool.not_true, Bool.false_eq_true, ite_false]
  rw [hsl]; simp only [bind_ok, h0n, hex, hlt5, decide_false, Bool.not_false, ite_true]
  rfl

theorem decode_lpm_slice_rejects_reserved_flags (wire : Array UInt8) (hsz : 5 ≤ wire.size)
    (hsmall : wire.size < 2 ^ 63) (hflag : (wire[0] &&& ~~~GRPC_FLAG_COMPRESSED) ≠ 0) :
    decode_lpm_slice wire 0 = .ok (#[], false, 0, false) := by
  unfold decode_lpm_slice GRPC_LPM_HEADER_LEN
  have hlen := int64_len_toInt wire hsmall
  have h0c : (Hiss.cast (0 : UInt32) : Int64) = 0 := by decide
  have h0le : (0 : Int64) ≤ Hiss.len wire := by
    rw [Int64.le_iff_toInt_le, hlen]; change 0 ≤ (wire.size : Int); omega
  have hsl := Hiss.slice_drop_eq wire 0 (by decide) (by change 0 ≤ (wire.size : Int); omega) hsmall
  have h0n : (0 : Int64).toInt.toNat = 0 := by decide
  have hex : wire.extract 0 wire.size = wire := by simp
  have hge5 : Hiss.len wire ≥ (Hiss.cast (5 : UInt32) : Int64) := by
    rw [ge_iff_le, Int64.le_iff_toInt_le, hlen]
    have h5 : (Hiss.cast (5 : UInt32) : Int64).toInt = 5 := by decide
    rw [h5]; omega
  have hg0 := Hiss.get_of_bounds wire 0 (by decide) (by omega)
  simp only [h0c, h0le, decide_true, Bool.not_true, Bool.false_eq_true, ite_false]
  rw [hsl]; simp only [bind_ok, h0n, hex, hge5, decide_true, Bool.not_true, Bool.false_eq_true, ite_false]
  rw [hg0]; simp only [bind_ok, h0n]
  have hb := beq_false_of_ne hflag
  simp only [hb, Bool.not_false, ite_true]
  rfl

theorem decode_lpm_slice_vectors :
    decode_lpm_slice #[0, 0, 0, 0, 3, 10, 20, 30] 0 = .ok (#[10, 20, 30], false, 8, true) ∧
    decode_lpm_slice #[1, 0, 0, 0, 2, 0xAA, 0xBB] 0 = .ok (#[0xAA, 0xBB], true, 7, true) ∧
    decode_lpm_slice #[2, 0, 0, 0, 0] 0 = .ok (#[], false, 0, false) ∧
    decode_lpm_slice #[0, 0, 0, 0, 4, 1, 2] 0 = .ok (#[], false, 0, false) := by
  decide

#guard pb_read_varint #[0x00] 0 == .ok (0, true, 1)
#guard pb_read_varint #[0x96, 0x01] 0 == .ok (150, true, 2)
#guard pb_read_varint #[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01] 0 ==
  .ok (0xFFFFFFFFFFFFFFFF, true, 10)
#guard pb_read_varint #[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x02] 0 ==
  .ok (0, false, 0)
#guard pb_read_varint #[0x80] 0 == .ok (0, false, 0)

theorem pb_read_varint_oob_noop (wire : Array UInt8) (idx : Int64)
    (hoob : idx < 0 ∨ idx ≥ Hiss.len wire) :
    pb_read_varint wire idx = .ok (0, false, idx) := by
  unfold pb_read_varint
  have hf : ((idx >= 0) && (idx < Hiss.len wire)) = false := by
    rcases hoob with h1 | h2
    · have hnot : ¬(idx ≥ 0) := fun h => by
        have := Int64.le_iff_toInt_le.mp h
        have := Int64.lt_iff_toInt_lt.mp h1; omega
      simp [hnot]
    · have hnot : ¬(idx < Hiss.len wire) := fun h => by
        have := Int64.le_iff_toInt_le.mp h2
        have := Int64.lt_iff_toInt_lt.mp h; omega
      simp [hnot]
  simp only [hf, Bool.not_false, ite_true]
  rfl

theorem pb_skip_field_unknown_wire_type_noop (wire : Array UInt8) (idx : Int64) (wt : UInt32)
    (hunk : wt ≠ PB_WIRE_VARINT ∧ wt ≠ PB_WIRE_I64 ∧ wt ≠ PB_WIRE_LEN ∧ wt ≠ PB_WIRE_I32) :
    pb_skip_field wire idx wt = .ok (false, idx) := by
  unfold pb_skip_field
  by_cases hpre : !((idx >= 0) && (sub_sat_i64 (Hiss.len wire) idx > 0))
  · simp only [hpre, ite_true]; rfl
  · simp only [hpre, ite_false, beq_false_of_ne hunk.1, beq_false_of_ne hunk.2.1,
      beq_false_of_ne hunk.2.2.1, beq_false_of_ne hunk.2.2.2, Bool.false_eq_true, ite_false]
    rfl

theorem pb_skip_field_fixed_vectors :
    pb_skip_field #[1, 2, 3, 4] 0 PB_WIRE_I32 = .ok (true, 4) ∧
    pb_skip_field #[1, 2, 3] 0 PB_WIRE_I32 = .ok (false, 0) ∧
    pb_skip_field #[1, 2, 3, 4, 5, 6, 7, 8] 0 PB_WIRE_I64 = .ok (true, 8) ∧
    pb_skip_field #[1, 2, 3] 0 3 = .ok (false, 0) := by
  decide

#guard pb_skip_field #[0x96, 0x01, 0xAA] 0 PB_WIRE_VARINT == .ok (true, 2)
#guard pb_skip_field #[2, 0xAA, 0xBB] 0 PB_WIRE_LEN == .ok (true, 3)
#guard pb_skip_field #[5, 0xAA, 0xBB] 0 PB_WIRE_LEN == .ok (false, 0)

end WingProofs.GrpcFramingProps

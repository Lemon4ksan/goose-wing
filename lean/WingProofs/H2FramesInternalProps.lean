-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import Hiss
import WingProofs.Gen.H2FramesInternal

namespace WingProofs.H2FramesInternalProps

open WingProofs.Gen.H2FramesInternal

theorem h2_read_be_u16_short_zero (s : Array UInt8) (hshort : s.size < 2) :
    h2_read_be_u16 s = .ok 0 := by
  unfold h2_read_be_u16
  have hlt : Hiss.len s < 2 := by
    rw [Int64.lt_iff_toInt_lt, Hiss.int64_len_toInt s (by omega)]
    have h2 : (2 : Int64).toInt = 2 := rfl; rw [h2]; omega
  simp [hlt, pure, Except.pure]

theorem h2_read_be_u24_short_zero (s : Array UInt8) (hshort : s.size < 3) :
    h2_read_be_u24 s = .ok 0 := by
  unfold h2_read_be_u24
  have hlt : Hiss.len s < 3 := by
    rw [Int64.lt_iff_toInt_lt, Hiss.int64_len_toInt s (by omega)]
    have h3 : (3 : Int64).toInt = 3 := rfl; rw [h3]; omega
  simp [hlt, pure, Except.pure]

theorem h2_read_be_u32_short_zero (s : Array UInt8) (hshort : s.size < 4) :
    h2_read_be_u32 s = .ok 0 := by
  unfold h2_read_be_u32
  have hlt : Hiss.len s < 4 := by
    rw [Int64.lt_iff_toInt_lt, Hiss.int64_len_toInt s (by omega)]
    have h4 : (4 : Int64).toInt = 4 := rfl; rw [h4]; omega
  simp [hlt, pure, Except.pure]

theorem h2_read_be_vectors :
    h2_read_be_u16 #[0x12, 0x34] = .ok 0x1234 ∧
    h2_read_be_u24 #[0x12, 0x34, 0x56] = .ok 0x00123456 ∧
    h2_read_be_u32 #[0x12, 0x34, 0x56, 0x78] = .ok 0x12345678 := by
  decide

theorem is_valid_h2_origin_scheme_empty_false :
    is_valid_h2_origin_scheme #[] = .ok false := by
  unfold is_valid_h2_origin_scheme
  have h0 : ¬(Hiss.len (#[] : Array UInt8) > 0) := by decide
  simp [h0, pure, Except.pure]

theorem is_valid_h2_origin_scheme_vectors :
    is_valid_h2_origin_scheme #[104, 116, 116, 112, 115] = .ok true ∧
    is_valid_h2_origin_scheme #[72, 116, 116, 112] = .ok false ∧
    is_valid_h2_origin_scheme #[49, 104, 116, 116, 112] = .ok false := by
  decide

theorem is_valid_h2_origin_port_len_bounds (s : Array UInt8)
    (hoob : s.size = 0 ∨ s.size > 5) (hlen : s.size < 2 ^ 63) :
    is_valid_h2_origin_port s = .ok false := by
  unfold is_valid_h2_origin_port
  have hc : ((Hiss.len s >= 1) && (Hiss.len s <= 5)) = false := by
    cases h : ((Hiss.len s >= 1) && (Hiss.len s <= 5))
    · rfl
    · exfalso
      simp only [Bool.and_eq_true, decide_eq_true_eq] at h
      have h1 := Int64.le_iff_toInt_le.mp h.1
      have h2 := Int64.le_iff_toInt_le.mp h.2
      rw [Hiss.int64_len_toInt s hlen] at h1 h2
      have c1 : (1 : Int64).toInt = 1 := rfl
      have c5 : (5 : Int64).toInt = 5 := rfl
      rw [c1] at h1; rw [c5] at h2; omega
  simp [hc, pure, Except.pure]

theorem is_valid_h2_origin_port_vectors :
    is_valid_h2_origin_port #[52, 52, 51] = .ok true ∧
    is_valid_h2_origin_port #[54, 53, 53, 51, 53] = .ok true ∧
    is_valid_h2_origin_port #[54, 53, 53, 51, 54] = .ok false ∧
    is_valid_h2_origin_port #[48, 56, 48] = .ok false := by
  decide

theorem calc_altsvc_payload_len_ok_bounded (origin_len alt_svc_len : Int64) (sid : UInt32)
    (len : UInt32) (hok : calc_altsvc_payload_len origin_len alt_svc_len sid = (len, true)) :
    len ≤ 16384 := by
  unfold calc_altsvc_payload_len at hok
  simp only [Id.run, pure, Pure.pure] at hok
  generalize htot : add_sat_u64 2 (add_sat_u64 (if sid == 0 then (Hiss.cast origin_len : UInt64) else 0) (Hiss.cast alt_svc_len : UInt64)) = total at hok
  by_cases hle : total ≤ 16384
  · simp only [hle, decide_true, Bool.not_true, Bool.false_eq_true, ite_false, Prod.mk.injEq] at hok
    rcases hok with ⟨rfl, _⟩
    rw [UInt32.le_iff_toNat_le, Hiss.cast_u64_u32_eq]
    simp only [UInt32.toNat_ofBitVec, BitVec.toNat_setWidth]
    have hle' := UInt64.le_iff_toNat_le.mp hle
    have h16k : (16384 : UInt64).toNat = 16384 := rfl
    have h16k32 : (16384 : UInt32).toNat = 16384 := rfl
    change total.toNat % 2 ^ 32 ≤ (16384 : UInt32).toNat
    rw [h16k] at hle'; rw [h16k32]; omega
  · simp only [hle, decide_false, Bool.not_false, ite_true, Prod.mk.injEq] at hok
    exact Bool.noConfusion hok.2

theorem validate_fixed_frame_length_exact_sizes (hdr : FrameHeader) :
    (hdr.frame_type = H2_FRAME_RST_STREAM →
      (validate_fixed_frame_length hdr = H2_ERR_NO_ERROR ↔ hdr.length = 4)) ∧
    (hdr.frame_type = H2_FRAME_WINDOW_UPDATE →
      (validate_fixed_frame_length hdr = H2_ERR_NO_ERROR ↔ hdr.length = 4)) ∧
    (hdr.frame_type = H2_FRAME_PING →
      (validate_fixed_frame_length hdr = H2_ERR_NO_ERROR ↔ hdr.length = 8)) ∧
    (hdr.frame_type = H2_FRAME_PRIORITY →
      (validate_fixed_frame_length hdr = H2_ERR_NO_ERROR ↔ hdr.length = 5)) := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro hft; unfold validate_fixed_frame_length; simp only [Id.run, pure, Pure.pure, hft]
    by_cases hl : hdr.length = 4 <;> simp [hl, H2_FRAME_RST_STREAM, H2_FRAME_SETTINGS,
      H2_ERR_NO_ERROR, H2_ERR_FRAME_SIZE_ERROR]
  · intro hft; unfold validate_fixed_frame_length; simp only [Id.run, pure, Pure.pure, hft]
    by_cases hl : hdr.length = 4 <;> simp [hl, H2_FRAME_WINDOW_UPDATE, H2_FRAME_RST_STREAM,
      H2_FRAME_SETTINGS, H2_ERR_NO_ERROR, H2_ERR_FRAME_SIZE_ERROR]
  · intro hft; unfold validate_fixed_frame_length; simp only [Id.run, pure, Pure.pure, hft]
    by_cases hl : hdr.length = 8 <;> simp [hl, H2_FRAME_PING, H2_FRAME_WINDOW_UPDATE,
      H2_FRAME_RST_STREAM, H2_FRAME_SETTINGS, H2_ERR_NO_ERROR, H2_ERR_FRAME_SIZE_ERROR]
  · intro hft; unfold validate_fixed_frame_length; simp only [Id.run, pure, Pure.pure, hft]
    by_cases hl : hdr.length = 5 <;> simp [hl, H2_FRAME_PRIORITY, H2_FRAME_PING,
      H2_FRAME_WINDOW_UPDATE, H2_FRAME_RST_STREAM, H2_FRAME_SETTINGS,
      H2_ERR_NO_ERROR, H2_ERR_FRAME_SIZE_ERROR]

theorem min_variable_frame_length_spec (hdr : FrameHeader) :
    (hdr.frame_type = H2_FRAME_GOAWAY → min_variable_frame_length hdr = 8) ∧
    (hdr.frame_type = H2_FRAME_PRIORITY_UPDATE → min_variable_frame_length hdr = 4) ∧
    (hdr.frame_type = H2_FRAME_ALTSVC → min_variable_frame_length hdr = 2) ∧
    (hdr.frame_type = H2_FRAME_DATA →
      min_variable_frame_length hdr = if (hdr.flags &&& H2_FLAG_PADDED) != 0 then 1 else 0) := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro hft; unfold min_variable_frame_length; rw [hft]; simp [Id.run, pure, Pure.pure]
  · intro hft; unfold min_variable_frame_length; rw [hft]
    simp [Id.run, pure, Pure.pure, H2_FRAME_PRIORITY_UPDATE, H2_FRAME_GOAWAY]
  · intro hft; unfold min_variable_frame_length; rw [hft]
    simp [Id.run, pure, Pure.pure, H2_FRAME_ALTSVC, H2_FRAME_PRIORITY_UPDATE, H2_FRAME_GOAWAY]
  · intro hft; unfold min_variable_frame_length; rw [hft]
    simp [Id.run, pure, Pure.pure, H2_FRAME_DATA, H2_FRAME_ALTSVC, H2_FRAME_PRIORITY_UPDATE,
      H2_FRAME_GOAWAY, H2_FRAME_PUSH_PROMISE]

theorem validate_frame_type_length_rejects_short_variable (hdr : FrameHeader)
    (hshort : hdr.length < min_variable_frame_length hdr) :
    validate_frame_type_length hdr ≠ H2_ERR_NO_ERROR := by
  unfold validate_frame_type_length
  simp only [Id.run, pure, Pure.pure]
  by_cases hfe : validate_fixed_frame_length hdr = H2_ERR_NO_ERROR
  · simp [hfe, hshort, H2_ERR_FRAME_SIZE_ERROR, H2_ERR_NO_ERROR]
  · simp [beq_false_of_ne hfe, hfe]

end WingProofs.H2FramesInternalProps

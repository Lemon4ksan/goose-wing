-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Pure-kernel formal proofs over `WingProofs.Gen.WireHpack`
-- (translated from goose-wing/wire/hpack.goose, RFC 7541 HPACK & RFC 9113).
import Hiss
import WingProofs.Gen.WireHpack

namespace WingProofs.WireHpackProps

open Hiss
open WingProofs.Gen.WireHpack

set_option maxRecDepth 2000 in
theorem hpack_prefix_mask_valid_bits :
    hpack_prefix_mask 1 = .ok 1 ∧
    hpack_prefix_mask 2 = .ok 3 ∧
    hpack_prefix_mask 3 = .ok 7 ∧
    hpack_prefix_mask 4 = .ok 15 ∧
    hpack_prefix_mask 5 = .ok 31 ∧
    hpack_prefix_mask 6 = .ok 63 ∧
    hpack_prefix_mask 7 = .ok 127 ∧
    hpack_prefix_mask 8 = .ok 255 := by
  decide

set_option maxRecDepth 2000 in
theorem hpack_prefix_mask_never_errors (bits : UInt8) :
    ∃ m, hpack_prefix_mask bits = .ok m := by
  unfold hpack_prefix_mask
  have hsz : HPACK_PREFIX_MASKS.size = 256 := rfl
  have hc := cast_u8_i64_toInt bits
  have hlt : bits.toNat < 256 := bits.toBitVec.isLt
  have hg := Hiss.get_of_bounds HPACK_PREFIX_MASKS (Hiss.cast bits : Int64) (by omega) (by omega)
  exact ⟨_, hg⟩

theorem hpack_decode_int_bad_prefix_noop (src : Array UInt8) (off : UInt64) (bits : UInt8)
    (hbad : bits = 0 ∨ bits > 8) :
    hpack_decode_int src off bits = .ok (0, false, off) := by
  unfold hpack_decode_int
  have hf : ((bits >= 1) && (bits <= 8)) = false := by
    rcases hbad with rfl | hgt
    · decide
    · have hnot : ¬(bits ≤ 8) := fun h => by
        have := UInt8.le_iff_toNat_le.mp h
        have := UInt8.lt_iff_toNat_lt.mp hgt; omega
      simp [hnot]
  simp [hf, pure, Except.pure]

theorem hpack_decode_int_oob_offset_noop (src : Array UInt8) (off : UInt64) (bits : UInt8)
    (hoob : off > 0x7FFFFFFFFFFFFFFF) :
    hpack_decode_int src off bits = .ok (0, false, off) := by
  unfold hpack_decode_int
  have hnot : ¬(off ≤ 0x7FFFFFFFFFFFFFFF) := fun h => by
    have := UInt64.le_iff_toNat_le.mp h
    have := UInt64.lt_iff_toNat_lt.mp hoob; omega
  split
  · rfl
  · simp [hnot, pure, Except.pure]

#guard hpack_decode_int #[0x1F, 0x9A, 0x0A] 0 5 == .ok (1337, true, 3)
#guard hpack_decode_int #[0x1F, 0x80] 0 5 == .ok (0, false, 0)
#guard hpack_decode_int #[0x1F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01] 0 5 == .ok (0, false, 0)

set_option maxRecDepth 2000 in
theorem hpack_decode_int_rfc7541_vectors :
    hpack_decode_int #[0x0A] 0 5 = .ok (10, true, 1) ∧
    hpack_decode_int #[0x2A] 0 8 = .ok (42, true, 1) ∧
    hpack_decode_int #[0x00] 0 1 = .ok (0, true, 1) ∧
    hpack_decode_int #[0x7E] 0 7 = .ok (126, true, 1) := by
  decide

theorem decode_hpack_int_multibyte_oob_rollback (src : Array UInt8) (off init_off max_p : UInt64)
    (hoob : off > 0x7FFFFFFFFFFFFFFF) :
    decode_hpack_int_multibyte src off init_off max_p = .ok (0, false, init_off) := by
  unfold decode_hpack_int_multibyte
  have hnot : ¬(off ≤ 0x7FFFFFFFFFFFFFFF) := fun h => by
    have := UInt64.le_iff_toNat_le.mp h
    have := UInt64.lt_iff_toNat_lt.mp hoob; omega
  simp [hnot, pure, Except.pure]

theorem new_dynamic_table_clamped (max_allowed : UInt64) :
    let dt := new_dynamic_table max_allowed
    dt.max_allowed_size ≤ HPACK_MAX_ARENA_BYTES ∧
    dt.current_max_size = dt.max_allowed_size ∧
    dt.pending_min_table_size = dt.max_allowed_size := by
  unfold new_dynamic_table
  simp only [Id.run, pure, Pure.pure]
  refine ⟨?_, trivial, trivial⟩
  unfold Hiss.min
  by_cases h : HPACK_MAX_ARENA_BYTES < max_allowed
  · simp only [h, ite_true]; exact UInt64.le_refl _
  · simp only [h, ite_false]
    rw [UInt64.le_iff_toNat_le]
    have := mt UInt64.lt_iff_toNat_lt.mpr h; omega

theorem init_hpack_state_iff (max_tbl : UInt64) (max_hdr : UInt32) :
    (init_hpack_state max_tbl max_hdr).2 = true ↔
      max_tbl ≤ HPACK_MAX_ARENA_BYTES ∧ max_hdr > 0 := by
  unfold init_hpack_state
  simp only [Id.run, pure, Pure.pure]
  by_cases h : (max_tbl ≤ HPACK_MAX_ARENA_BYTES) && (max_hdr > 0)
  · simp only [h, Bool.not_true, Bool.false_eq_true, ite_false, true_iff]
    simp only [Bool.and_eq_true, decide_eq_true_eq] at h
    exact h
  · have hf : ((max_tbl ≤ HPACK_MAX_ARENA_BYTES) && (max_hdr > 0)) = false := by
      cases hc : ((max_tbl ≤ HPACK_MAX_ARENA_BYTES) && (max_hdr > 0)) <;> simp_all
    simp only [hf, Bool.not_false, ite_true, Bool.false_eq_true, false_iff]
    intro ⟨h1, h2⟩
    apply h; simp [h1, h2]

theorem make_h2_response_pseudo_iff (status : Int32) :
    (make_h2_response_pseudo status).2 = true ↔
      100 ≤ status.toInt ∧ status.toInt ≤ 599 ∧ status ≠ 101 := by
  unfold make_h2_response_pseudo
  simp only [Id.run, pure, Pure.pure]
  by_cases h : ((status >= 100) && (status <= 599)) && (status != 101)
  · simp only [h, Bool.not_true, Bool.false_eq_true, ite_false, true_iff]
    simp only [Bool.and_eq_true, decide_eq_true_eq, bne_iff_ne, ge_iff_le,
      Int32.le_iff_toInt_le] at h
    have h100 : (100 : Int32).toInt = 100 := rfl
    have h599 : (599 : Int32).toInt = 599 := rfl
    rw [h100, h599] at h
    exact ⟨h.1.1, h.1.2, h.2⟩
  · have hf : (((status >= 100) && (status <= 599)) && (status != 101)) = false := by
      cases hc : (((status >= 100) && (status <= 599)) && (status != 101)) <;> simp_all
    simp only [hf, Bool.not_false, ite_true, Bool.false_eq_true, false_iff]
    intro ⟨h1, h2, h3⟩
    apply h
    simp only [Bool.and_eq_true, decide_eq_true_eq, bne_iff_ne, ge_iff_le, Int32.le_iff_toInt_le]
    have h100 : (100 : Int32).toInt = 100 := rfl
    have h599 : (599 : Int32).toInt = 599 := rfl
    rw [h100, h599]
    exact ⟨⟨h1, h2⟩, h3⟩

end WingProofs.WireHpackProps

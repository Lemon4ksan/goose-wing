-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import Hiss
import WingProofs.Gen.RfcHuffman

namespace WingProofs.RfcHuffmanProps

open WingProofs.Gen.RfcHuffman

theorem new_huff_context_spec :
    new_huff_context.fstate = 0 ∧ new_huff_context.flags = HUFF_ACCEPTED := by
  decide

set_option maxRecDepth 4096 in
private theorem huff_sym_lens_size : HUFF_SYM_LENS.size = 256 := rfl

set_option maxRecDepth 4096 in
theorem huff_sym_lens_rfc7541_bounds (b : UInt8) :
    let l := HUFF_SYM_LENS[b.toNat]'(by rw [huff_sym_lens_size]; exact b.toBitVec.isLt)
    5 ≤ l ∧ l ≤ 30 := by
  have hall : ∀ x : UInt8,
      let l := HUFF_SYM_LENS[x.toNat]'(by rw [huff_sym_lens_size]; exact x.toBitVec.isLt)
      5 ≤ l ∧ l ≤ 30 := by
    decide
  exact hall b

theorem huff_encoded_byte_len_empty_zero :
    huff_encoded_byte_len #[] = .ok 0 := by
  decide

set_option maxRecDepth 4096 in
theorem huff_encoded_byte_len_rfc7541_appendix_c_vectors :
    huff_encoded_byte_len #[119, 119, 119, 46, 101, 120, 97, 109, 112, 108, 101, 46, 99, 111, 109] = .ok 12 ∧
    huff_encoded_byte_len #[110, 111, 45, 99, 97, 99, 104, 101] = .ok 6 ∧
    huff_encoded_byte_len #[99, 117, 115, 116, 111, 109, 45, 107, 101, 121] = .ok 8 ∧
    huff_encoded_byte_len #[99, 117, 115, 116, 111, 109, 45, 118, 97, 108, 117, 101] = .ok 9 := by
  decide

theorem hpack_decode_int_oob_transactional (src : Array UInt8) (offset : UInt64) (p : UInt8)
    (hoob : ¬((Hiss.cast offset : Int64) ≥ 0 ∧ (Hiss.cast offset : Int64) < Hiss.len src)) :
    hpack_decode_int src offset p = .ok (0, offset, false) := by
  unfold hpack_decode_int
  dsimp only
  have hc : (((Hiss.cast offset : Int64) >= 0) && ((Hiss.cast offset : Int64) < Hiss.len src)) = false := by
    cases h : (((Hiss.cast offset : Int64) >= 0) && ((Hiss.cast offset : Int64) < Hiss.len src))
    · rfl
    · exfalso; simp only [Bool.and_eq_true, decide_eq_true_eq] at h; exact hoob h
  simp only [hc, Bool.not_false, ite_true, pure, Except.pure]

theorem hpack_decode_int_bad_prefix_transactional (src : Array UInt8) (offset : UInt64) (p : UInt8)
    (hbad : p = 0 ∨ p > 8) :
    hpack_decode_int src offset p = .ok (0, offset, false) := by
  unfold hpack_decode_int
  dsimp only
  have hc : ((p >= 1) && (p <= 8)) = false := by
    cases h : ((p >= 1) && (p <= 8))
    · rfl
    · exfalso
      simp only [Bool.and_eq_true, decide_eq_true_eq] at h
      have h1 := UInt8.le_iff_toNat_le.mp h.1
      have h2 := UInt8.le_iff_toNat_le.mp h.2
      rcases hbad with rfl | hgt
      · exact absurd h1 (by decide)
      · have := UInt8.lt_iff_toNat_lt.mp hgt; omega
  cases (((Hiss.cast offset : Int64) >= 0) && ((Hiss.cast offset : Int64) < Hiss.len src))
  · simp only [Bool.not_false, ite_true, pure, Except.pure]
  · simp only [Bool.not_true, Bool.false_eq_true, ite_false, hc, Bool.not_false, ite_true,
      pure, Except.pure]

theorem hpack_decode_int_rfc7541_appendix_c1_vectors :
    hpack_decode_int #[0x0A] 0 5 = .ok (10, 1, true) ∧
    hpack_decode_int #[0x1F, 0x9A, 0x0A] 0 5 = .ok (1337, 3, true) ∧
    hpack_decode_int #[0x2A] 0 8 = .ok (42, 1, true) ∧
    hpack_decode_int #[0x1F, 0x80] 0 5 = .ok (0, 0, false) ∧
    hpack_decode_int #[0x1F, 0xFF, 0xFF, 0xFF, 0xFF, 0x10] 0 5 = .ok (0, 5, false) := by
  decide

end WingProofs.RfcHuffmanProps

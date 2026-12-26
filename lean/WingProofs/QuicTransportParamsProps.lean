-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import Hiss
import WingProofs.Gen.QuicTransportParams

namespace WingProofs.QuicTransportParamsProps

open Hiss
open WingProofs.Gen.QuicTransportParams

theorem mark_tp_seen_fresh_sets_bit (mask bit : UInt64) (h0 : (mask &&& bit) = 0) :
    mark_tp_seen mask bit = (true, mask ||| bit) := by
  unfold mark_tp_seen
  simp [h0, Id.run, pure, Pure.pure]

theorem mark_tp_seen_duplicate_rejected (mask bit : UInt64) (hne : (mask &&& bit) ≠ 0) :
    mark_tp_seen mask bit = (false, mask) := by
  unfold mark_tp_seen
  simp [beq_false_of_ne hne, Id.run, pure, Pure.pure]

theorem mark_tp_seen_second_call_always_fails (mask bit : UInt64) (hbit : bit ≠ 0) :
    let (_, mask1) := mark_tp_seen mask bit
    (mark_tp_seen mask1 bit).1 = false := by
  unfold mark_tp_seen
  by_cases h0 : (mask &&& bit) = 0
  · simp only [h0, beq_self_eq_true, Bool.not_true, Bool.false_eq_true, ite_false,
      Id.run, pure, Pure.pure]
    have hset : ((mask ||| bit) &&& bit) ≠ 0 := by
      intro heq
      have h1 : (mask ||| bit) &&& bit = bit := by
        apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i _
        simp only [UInt64.toBitVec_and, UInt64.toBitVec_or, BitVec.getLsbD_and, BitVec.getLsbD_or]
        cases mask.toBitVec.getLsbD i <;> cases bit.toBitVec.getLsbD i <;> rfl
      rw [h1] at heq; exact hbit heq
    simp [beq_false_of_ne hset]
  · simp [beq_false_of_ne h0, Id.run, pure, Pure.pure]

private theorem varint_len_eq_1_of_high_zero (b : UInt8) (h1 : (b &&& 0xC0) = 0) :
    quic_varint_len b = 1 := by
  have hall : ∀ x : UInt8, (x &&& 0xC0) = 0 → quic_varint_len x = 1 := by decide
  exact hall b h1

theorem decode_tp_exact_varint_empty_false :
    decode_tp_exact_varint #[] = .ok (0, false) := by
  decide

theorem decode_tp_exact_varint_1byte_exact (b : UInt8) (h1 : (b &&& 0xC0) = 0) :
    decode_tp_exact_varint #[b] = .ok ((Hiss.cast (b &&& 0x3F) : UInt64), true) := by
  unfold decode_tp_exact_varint decode_varint_cursor
  have hv1 : quic_varint_len b = 1 := varint_len_eq_1_of_high_zero b h1
  have hlen1 : Hiss.len #[b] = 1 := by unfold Hiss.len; rfl
  have h1eq : (Hiss.cast (1 : UInt8) : Int64) = 1 := by decide
  simp [hlen1, hv1, h1eq, Hiss.bind_ok, pure, Except.pure]

theorem decode_tp_exact_varint_rejects_trailing_bytes (b extra : UInt8) (h1 : (b &&& 0xC0) = 0) :
    decode_tp_exact_varint #[b, extra] = .ok (0, false) := by
  unfold decode_tp_exact_varint decode_varint_cursor
  have hv1 : quic_varint_len b = 1 := varint_len_eq_1_of_high_zero b h1
  have hlen2 : Hiss.len #[b, extra] = 2 := by unfold Hiss.len; rfl
  have h1eq : (Hiss.cast (1 : UInt8) : Int64) = 1 := by decide
  simp [hlen2, hv1, h1eq, Hiss.bind_ok, pure, Except.pure]

theorem decode_tp_exact_varint_rfc9000_vectors :
    decode_tp_exact_varint #[0x25] = .ok (37, true) ∧
    decode_tp_exact_varint #[0x7B, 0xBD] = .ok (15293, true) ∧
    decode_tp_exact_varint #[0x9D, 0x7F, 0x3E, 0x7D] = .ok (494878333, true) ∧
    decode_tp_exact_varint #[0xC2, 0x19, 0x7C, 0x5E, 0xFF, 0x14, 0xE8, 0x8C] =
      .ok (151288809941952652, true) ∧
    decode_tp_exact_varint #[0x7B] = .ok (0, false) ∧
    decode_tp_exact_varint #[0x7B, 0xBD, 0x00] = .ok (0, false) := by
  decide

end WingProofs.QuicTransportParamsProps

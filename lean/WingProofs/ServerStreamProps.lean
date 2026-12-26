-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.ServerStream` (generated from server/stream_internal.goose).
-- Covers cork flush error classification, RFC 9114 HTTP/3 DATA frame varint header budget
-- conservation (`h3_wire_len (h3_max_data_payload_for_credit credit) ≤ credit` for ALL credit ≥ 3),
-- and flow-control window threshold totality & positive floor (`≥ 1`).
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.ServerStream

namespace WingProofs.ServerStreamProps

open Hiss
open WingProofs.Gen.ServerStream

#guard cork_flush_error_code CORK_WOULD_BLOCK true == CORK_WOULD_BLOCK
#guard cork_flush_error_code 0 false == CORK_WOULD_BLOCK
#guard cork_flush_error_code 0 true == -1
#guard cork_flush_error_code (-1) false == -1
#guard h3_max_data_payload_for_credit 0 == 0
#guard h3_max_data_payload_for_credit 2 == 0
#guard h3_max_data_payload_for_credit 3 == 1
#guard h3_max_data_payload_for_credit 65 == 63
#guard h3_max_data_payload_for_credit 66 == 63
#guard h3_max_data_payload_for_credit 16386 == 16383
#guard h3_max_data_payload_for_credit 16387 == 16382
#guard calc_window_threshold 0 50 == .ok 1
#guard calc_window_threshold 65536 50 == .ok 32768

-- `cork_flush_error_code` returns `CORK_WOULD_BLOCK` (-2) iff already blocked or partial non-empty flush, else `-1`.
theorem cork_flush_error_code_iff (flushed : Int32) (is_empty : Bool) :
    (cork_flush_error_code flushed is_empty = CORK_WOULD_BLOCK ↔
      flushed = CORK_WOULD_BLOCK ∨ (flushed ≥ 0 ∧ is_empty = false)) ∧
    (cork_flush_error_code flushed is_empty = CORK_WOULD_BLOCK ∨
      cork_flush_error_code flushed is_empty = -1) := by
  unfold cork_flush_error_code
  dsimp only [Id.run, pure, Pure.pure]
  by_cases hc : (flushed == CORK_WOULD_BLOCK) || ((flushed >= 0) && (!is_empty))
  · simp only [hc, ↓reduceIte, true_iff, true_or, and_true]
    simp only [Bool.or_eq_true, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq, Bool.not_eq_true'] at hc
    exact hc
  · have hcf := Bool.eq_false_iff.mpr hc
    simp only [hcf, Bool.false_eq_true, ↓reduceIte, or_true, and_true]
    constructor
    · intro h; cases h
    · intro hor
      exact absurd (by
        simp only [Bool.or_eq_true, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq, Bool.not_eq_true']
        exact hor) hc

-- RFC 9114 §7.2.1 + RFC 9000 §16: exact wire size of an HTTP/3 DATA frame (1B type + varint len + payload).
def h3_data_frame_wire_bytes (payload_len : Int) : Int :=
  let varint_len : Int :=
    if payload_len < 64 then 1
    else if payload_len < 16384 then 2
    else if payload_len < 1073741824 then 4
    else 8
  1 + varint_len + payload_len

-- RFC 9114 QUIC flow-control conservation: for EVERY `credit` (`< 3` -> 0; `≥ 3` -> positive payload),
-- the resulting HTTP/3 DATA frame (type + varint length + payload) NEVER exceeds `credit` bytes!
theorem h3_max_data_payload_fits_credit (credit : Int64) :
    (credit.toInt < 3 → h3_max_data_payload_for_credit credit = 0) ∧
    (3 ≤ credit.toInt →
      let p := (h3_max_data_payload_for_credit credit).toInt
      1 ≤ p ∧ h3_data_frame_wire_bytes p ≤ credit.toInt) := by
  have hsub : ∀ (a k : Int64), 0 ≤ k.toInt → k.toInt ≤ a.toInt → (a - k).toInt = a.toInt - k.toInt := by
    intro a k hk hle
    have hhi := Hiss.int64_toInt_lt a
    rw [Int64.toInt_sub]
    unfold Int.bmod; dsimp only
    have hp : ((2 ^ 64 : Nat) : Int) = 18446744073709551616 := rfl
    rw [hp, Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]
  have h3 : (3 : Int64).toInt = 3 := rfl
  have h2 : (2 : Int64).toInt = 2 := rfl
  have h5 : (5 : Int64).toInt = 5 := rfl
  have h9 : (9 : Int64).toInt = 9 := rfl
  have h65 : (65 : Int64).toInt = 65 := by decide
  have h16k : (16386 : Int64).toInt = 16386 := by decide
  have h1g : (1073741828 : Int64).toInt = 1073741828 := by decide
  unfold h3_max_data_payload_for_credit
  dsimp only [Id.run, pure, Pure.pure]
  constructor
  · intro hlt
    have hl : credit < 3 := Int64.lt_iff_toInt_lt.mpr (by omega)
    simp [hl]
  · intro hge3
    have hnl3 : ¬(credit < 3) := fun h => by have := Int64.lt_iff_toInt_lt.mp h; omega
    simp only [hnl3, ↓reduceIte]
    unfold h3_data_frame_wire_bytes
    by_cases c1 : credit ≤ 65
    · have hc1 : credit.toInt ≤ 65 := by have := Int64.le_iff_toInt_le.mp c1; omega
      simp only [c1, ↓reduceIte]
      rw [hsub credit 2 (by omega) (by omega)]
      simp only [h2]
      have hl64 : credit.toInt - 2 < 64 := by omega
      simp [hl64]; omega
    · have hc1 : 65 < credit.toInt := by have := Int64.lt_iff_toInt_lt.mp (Int64.not_le.mp c1); omega
      simp only [c1, ↓reduceIte]
      by_cases c2 : credit ≤ 16386
      · have hc2 : credit.toInt ≤ 16386 := by have := Int64.le_iff_toInt_le.mp c2; omega
        simp only [c2, ↓reduceIte]
        rw [hsub credit 3 (by omega) (by omega)]
        simp only [h3]
        repeat (first | omega | split)
      · have hc2 : 16386 < credit.toInt := by have := Int64.lt_iff_toInt_lt.mp (Int64.not_le.mp c2); omega
        simp only [c2, ↓reduceIte]
        by_cases c3 : credit ≤ 1073741828
        · have hc3 : credit.toInt ≤ 1073741828 := by have := Int64.le_iff_toInt_le.mp c3; omega
          simp only [c3, ↓reduceIte]
          rw [hsub credit 5 (by omega) (by omega)]
          simp only [h5]
          repeat (first | omega | split)
        · have hc3 : 1073741828 < credit.toInt := by have := Int64.lt_iff_toInt_lt.mp (Int64.not_le.mp c3); omega
          simp only [c3, ↓reduceIte]
          rw [hsub credit 9 (by omega) (by omega)]
          simp only [h9]
          repeat (first | omega | split)

-- `calc_window_threshold` NEVER aborts and ALWAYS returns a threshold `≥ 1` (prevents 0-threshold spin).
theorem calc_window_threshold_total_ge_one (window_size : UInt64) (pct : UInt32) :
    ∃ t, calc_window_threshold window_size pct = .ok t ∧ 1 ≤ t.toNat := by
  unfold calc_window_threshold Hiss.div
  simp only [Hiss.goose_int_toInt_u64,
    show GooseInt.signed UInt64 = false from rfl,
    show ((100 : UInt64).toNat : Int) = 100 from rfl,
    show ((100 : Int) == 0) = false from rfl,
    Bool.false_and, Bool.false_eq_true, ↓reduceIte, bind, Except.bind, pure, Except.pure]
  refine ⟨_, rfl, ?_⟩
  unfold Hiss.max
  split
  · decide
  · rename_i hnot
    exact UInt64.le_iff_toNat_le.mp (UInt64.not_lt.mp hnot)

end WingProofs.ServerStreamProps

-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.CoreIoRing` (generated from core/io/ring.goose).
-- Covers 4096-byte fixed ring buffer capacity, clear, commit_written bounds/rollback, and read_slices.
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.CoreIoRing

namespace WingProofs.CoreIoRingProps

open Hiss
open WingProofs.Gen.CoreIoRing

#guard len new_ring_buffer == 0
#guard cap new_ring_buffer == 4096
#guard available new_ring_buffer == 4096
#guard is_empty new_ring_buffer == true
#guard is_full new_ring_buffer == false
#guard (commit_written new_ring_buffer (-1)).1 == IoError.InvalidArgument
#guard (commit_written new_ring_buffer 4097).1 == IoError.BufferFull
#guard (commit_written new_ring_buffer 100).1 == IoError.None
#guard (commit_written new_ring_buffer 100).2.count == 100
#guard (commit_written new_ring_buffer 100).2.tail == 100

theorem new_ring_buffer_invariants :
    new_ring_buffer.storage.size = 4096 ∧
    len new_ring_buffer = 0 ∧
    cap new_ring_buffer = 4096 ∧
    is_empty new_ring_buffer = true ∧
    is_full new_ring_buffer = false ∧
    available new_ring_buffer = 4096 := by
  exact ⟨by simp [new_ring_buffer, Id.run, pure, Pure.pure], rfl, rfl, rfl, by decide, by decide⟩

theorem ring_empty_full_disjoint (rb : RingBuffer) :
    ¬(is_empty rb = true ∧ is_full rb = true) := by
  unfold is_empty is_full
  dsimp only [Id.run, pure, Pure.pure]
  simp only [beq_iff_eq, decide_eq_true_eq]
  rintro ⟨h0, hfull⟩
  rw [h0] at hfull
  exact absurd hfull (by decide)

theorem ring_clear_spec (rb : RingBuffer) :
    let r := clear__RingBuffer rb
    r.head = 0 ∧ r.tail = 0 ∧ r.count = 0 ∧ r.storage = rb.storage ∧
    is_empty r = true ∧ is_full r = false := by
  exact ⟨rfl, rfl, rfl, rfl, rfl, by unfold is_full clear__RingBuffer; simp [Id.run, pure, Pure.pure]⟩

theorem ring_clear_idempotent (rb : RingBuffer) :
    clear__RingBuffer (clear__RingBuffer rb) = clear__RingBuffer rb := rfl

theorem commit_written_neg_rejects_unchanged (rb : RingBuffer) (n : Int64) (hneg : n < 0) :
    commit_written rb n = (IoError.InvalidArgument, rb) := by
  unfold commit_written
  dsimp only [Id.run, pure, Pure.pure]
  have hnot : ¬(n >= 0) := Int64.not_le.mpr hneg
  simp [hnot]

theorem commit_written_overflow_rejects_unchanged (rb : RingBuffer) (n : Int64)
    (hnonneg : n ≥ 0) (hgt : n > available rb) :
    commit_written rb n = (IoError.BufferFull, rb) := by
  unfold commit_written
  dsimp only [Id.run, pure, Pure.pure]
  have hnot : ¬(n <= available rb) := Int64.not_le.mpr hgt
  simp [hnonneg, hnot]

theorem commit_written_zero_noop (rb : RingBuffer) (havail : 0 ≤ available rb) :
    commit_written rb 0 = (IoError.None, rb) := by
  unfold commit_written
  dsimp only [Id.run, pure, Pure.pure]
  simp [havail]

-- After any successful `commit_written`, `tail` stays strictly in `[0, 4095]` via `& 4095`.
theorem commit_written_tail_in_bounds (rb : RingBuffer) (n : Int64)
    (h : (commit_written rb n).1 = IoError.None)
    (ht0 : 0 ≤ rb.tail.toInt) (ht_lt : rb.tail.toInt < 4096) :
    0 ≤ (commit_written rb n).2.tail.toInt ∧ (commit_written rb n).2.tail.toInt < 4096 := by
  unfold commit_written at h ⊢
  dsimp only [Id.run, pure, Pure.pure] at h ⊢
  by_cases h1 : n >= 0
  · simp only [h1, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h ⊢
    by_cases h2 : n <= available rb
    · simp only [h2, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h ⊢
      by_cases h3 : n > 0
      · simp only [h3, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
        let s := add_sat_i64 rb.tail n
        have hm : (s &&& 4095).toBitVec.toNat = s.toBitVec.toNat % 4096 := by
          rw [Int64.toBitVec_and, BitVec.toNat_and,
            show (4095 : Int64).toBitVec.toNat = 2 ^ 12 - 1 from by decide,
            Nat.and_two_pow_sub_one_eq_mod]
        have hlt : (s &&& 4095).toBitVec.toNat < 4096 := by
          rw [hm]; exact Nat.mod_lt _ (by decide)
        change 0 ≤ (s &&& 4095).toInt ∧ (s &&& 4095).toInt < 4096
        rw [Int64.toInt, BitVec.toInt_eq_toNat_cond, ite_eq_left (by omega)]
        omega
      · simp only [decide_eq_false h3, Bool.not_false, ↓reduceIte]
        exact ⟨ht0, ht_lt⟩
    · simp [h2] at h
  · simp [h1] at h

theorem read_slices_empty_when_count_nonpos (rb : RingBuffer) (h : rb.count ≤ 0) :
    read_slices rb = .ok (#[], #[]) := by
  have hmin : (Hiss.min rb.count 4096) ≤ 0 := by
    unfold Hiss.min
    split
    · rename_i hlt
      exfalso
      have h1 := Int64.lt_iff_toInt_lt.mp hlt
      have h2 := Int64.le_iff_toInt_le.mp h
      have h4096 : (4096 : Int64).toInt = 4096 := by decide
      have h0 : (0 : Int64).toInt = 0 := rfl
      omega
    · exact h
  have hnot : ¬(Hiss.min rb.count 4096 > 0) := Int64.not_lt.mpr hmin
  unfold read_slices
  simp [hnot, pure, Except.pure]

theorem contiguous_readable_empty_when_count_nonpos (rb : RingBuffer) (h : rb.count ≤ 0) :
    contiguous_readable rb = .ok #[] := by
  unfold contiguous_readable
  rw [read_slices_empty_when_count_nonpos rb h]
  rfl

end WingProofs.CoreIoRingProps

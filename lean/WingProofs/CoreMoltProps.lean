-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.CoreMolt` (generated from core/io/molt.goose).
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.CoreMolt

namespace WingProofs.CoreMoltProps

open Hiss
open WingProofs.Gen.CoreMolt

#guard molt_next_gen 0 == 1
#guard molt_next_gen 0xFFFFFFFFFFFFFFFF == 1
#guard molt_next_gen_u16 0xFFFF == 1
#guard molt_next_gen_u16 42 == 43

private theorem u8_or_and_self (mask bit : UInt8) : (mask ||| bit) &&& bit = bit := by
  apply UInt8.eq_of_toBitVec_eq
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [UInt8.toBitVec_and, UInt8.toBitVec_or, BitVec.getLsbD_and, BitVec.getLsbD_or]
  cases bit.toBitVec.getLsbD i <;> simp

private theorem u8_and_not_and_self (mask bit : UInt8) : (mask &&& ~~~bit) &&& bit = 0 := by
  apply UInt8.eq_of_toBitVec_eq
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [UInt8.toBitVec_and, UInt8.toBitVec_not, BitVec.getLsbD_and, BitVec.getLsbD_not]
  cases mask.toBitVec.getLsbD i <;> cases bit.toBitVec.getLsbD i <;> simp [hi]

private theorem u8_and_not_idem (mask bit : UInt8) :
    (mask &&& ~~~bit) &&& ~~~bit = mask &&& ~~~bit := by
  apply UInt8.eq_of_toBitVec_eq
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [UInt8.toBitVec_and, UInt8.toBitVec_not, BitVec.getLsbD_and, BitVec.getLsbD_not]
  cases mask.toBitVec.getLsbD i <;> cases bit.toBitVec.getLsbD i <;> simp [hi]

theorem molt_next_gen_nonzero (cur : UInt64) : molt_next_gen cur ≠ 0 := by
  unfold molt_next_gen
  dsimp only [Id.run, pure, Pure.pure]
  by_cases h : cur + 1 = 0
  · simp [h]
  · simp [h]

theorem molt_next_gen_advances (cur : UInt64) : molt_next_gen cur ≠ cur := by
  unfold molt_next_gen
  dsimp only [Id.run, pure, Pure.pure]
  by_cases h : cur + 1 = 0
  · simp only [h, beq_self_eq_true, ↓reduceIte]
    intro heq
    subst heq
    exact absurd h (by decide)
  · simp only [beq_false_of_ne h, Bool.false_eq_true, ↓reduceIte]
    intro heq
    have ht := congrArg UInt64.toNat heq
    have hc : cur.toNat < 2 ^ 64 := cur.toBitVec.isLt
    rw [UInt64.toNat_add, show (1 : UInt64).toNat = 1 from rfl] at ht
    by_cases hlast : cur.toNat + 1 < 2 ^ 64
    · rw [Nat.mod_eq_of_lt hlast] at ht; omega
    · have : cur.toNat = 2 ^ 64 - 1 := by omega
      rw [this] at ht; simp at ht

theorem molt_next_gen_u16_nonzero (cur : UInt16) : molt_next_gen_u16 cur ≠ 0 := by
  unfold molt_next_gen_u16
  dsimp only [Id.run, pure, Pure.pure]
  by_cases h : cur + 1 = 0 <;> simp [h]

theorem molt_next_gen_u16_advances (cur : UInt16) : molt_next_gen_u16 cur ≠ cur := by
  unfold molt_next_gen_u16
  dsimp only [Id.run, pure, Pure.pure]
  by_cases h : cur + 1 = 0
  · simp only [h, beq_self_eq_true, ↓reduceIte]
    intro heq; subst heq; exact absurd h (by decide)
  · simp only [beq_false_of_ne h, Bool.false_eq_true, ↓reduceIte]
    intro heq
    have ht := congrArg UInt16.toNat heq
    have hc : cur.toNat < 2 ^ 16 := cur.toBitVec.isLt
    rw [UInt16.toNat_add, show (1 : UInt16).toNat = 1 from rfl] at ht
    by_cases hlast : cur.toNat + 1 < 2 ^ 16
    · rw [Nat.mod_eq_of_lt hlast] at ht; omega
    · have : cur.toNat = 2 ^ 16 - 1 := by omega
      rw [this] at ht; simp at ht

theorem molt_has_set_op (mask bit : UInt8) (hbit : bit ≠ 0) :
    molt_has_op (molt_set_op mask bit) bit = true := by
  unfold molt_has_op molt_set_op
  dsimp only [Id.run, pure, Pure.pure]
  rw [u8_or_and_self]
  exact bne_iff_ne.mpr hbit

theorem molt_set_op_idempotent (mask bit : UInt8) :
    molt_set_op (molt_set_op mask bit) bit = molt_set_op mask bit := by
  unfold molt_set_op
  dsimp only [Id.run, pure, Pure.pure]
  apply UInt8.eq_of_toBitVec_eq
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [UInt8.toBitVec_or, BitVec.getLsbD_or]
  cases mask.toBitVec.getLsbD i <;> cases bit.toBitVec.getLsbD i <;> simp

theorem molt_clear_op_clears_both (mask cancel bit : UInt8) :
    molt_has_op (molt_clear_op mask cancel bit).1 bit = false ∧
    molt_has_op (molt_clear_op mask cancel bit).2 bit = false := by
  unfold molt_has_op molt_clear_op
  dsimp only [Id.run, pure, Pure.pure]
  simp [u8_and_not_and_self]

theorem molt_clear_op_idempotent (mask cancel bit : UInt8) :
    molt_clear_op (molt_clear_op mask cancel bit).1 (molt_clear_op mask cancel bit).2 bit =
      molt_clear_op mask cancel bit := by
  unfold molt_clear_op
  dsimp only [Id.run, pure, Pure.pure]
  apply Prod.ext <;> exact u8_and_not_idem _ bit

theorem molt_mask_pending_zero (mask : UInt8) :
    molt_mask_pending mask 0 = false ∧ molt_mask_pending 0 mask = false := by
  unfold molt_mask_pending
  dsimp only [Id.run, pure, Pure.pure]
  have h1 : mask &&& 0 = 0 := by
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i _; simp
  have h2 : 0 &&& mask = 0 := by
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i _; simp
  simp [h1, h2]

theorem molt_mask_pending_comm (a b : UInt8) :
    molt_mask_pending a b = molt_mask_pending b a := by
  unfold molt_mask_pending
  dsimp only [Id.run, pure, Pure.pure]
  have h : b &&& a = a &&& b := by
    apply UInt8.eq_of_toBitVec_eq; exact BitVec.and_comm b.toBitVec a.toBitVec
  rw [h]

theorem molt_begin_drain_mask_spec (phase : MoltPhase) (ops_mask drain_mask : UInt8) :
    ((molt_begin_drain_mask phase ops_mask drain_mask).1 = true ↔ phase = MoltPhase.Live) ∧
    (phase = MoltPhase.Live →
      (molt_begin_drain_mask phase ops_mask drain_mask).2 =
        if molt_mask_pending ops_mask drain_mask then MoltPhase.Draining else MoltPhase.Ready) ∧
    (phase ≠ MoltPhase.Live →
      molt_begin_drain_mask phase ops_mask drain_mask = (false, phase)) := by
  cases phase <;> simp [molt_begin_drain_mask, Id.run, pure, Pure.pure]

theorem molt_can_reclaim_mask_iff (phase : MoltPhase) (ops_mask drain_mask : UInt8) :
    molt_can_reclaim_mask phase ops_mask drain_mask = true ↔
      phase = MoltPhase.Ready ∧ (ops_mask &&& drain_mask) = 0 := by
  cases phase <;> simp [molt_can_reclaim_mask, molt_mask_pending, Id.run, pure, Pure.pure]

theorem molt_arm_postcondition (m : MoltSlot) :
    (molt_arm m).2.1 = true →
      m.phase = MoltPhase.Free ∧
      m.inflight_ops = 0 ∧
      m.ops_mask = 0 ∧
      (molt_arm m).1 ≠ 0 ∧
      (molt_arm m).1 = (molt_arm m).2.2.generation ∧
      (molt_arm m).2.2.phase = MoltPhase.Live ∧
      (molt_arm m).2.2.cancel_mask = 0 := by
  unfold molt_arm
  dsimp only [Id.run, pure, Pure.pure]
  by_cases hp : m.phase = MoltPhase.Free <;>
    by_cases hi : m.inflight_ops = 0 <;>
    by_cases ho : m.ops_mask = 0 <;>
    by_cases hg : m.generation = 0 <;>
    simp_all

theorem molt_arm_rejects_leaves_unchanged (m : MoltSlot) :
    (molt_arm m).2.1 = false → (molt_arm m).1 = 0 ∧ (molt_arm m).2.2 = m := by
  unfold molt_arm
  dsimp only [Id.run, pure, Pure.pure]
  by_cases hp : m.phase = MoltPhase.Free <;>
    by_cases hi : m.inflight_ops = 0 <;>
    by_cases ho : m.ops_mask = 0 <;>
    by_cases hg : m.generation = 0 <;>
    simp_all

theorem molt_begin_op_requires_live (m : MoltSlot) :
    (molt_begin_op m).1 = true →
      m.phase = MoltPhase.Live ∧
      m.inflight_ops < MOLT_MAX_INFLIGHT ∧
      (molt_begin_op m).2.inflight_ops = m.inflight_ops + 1 := by
  unfold molt_begin_op
  dsimp only [Id.run, pure, Pure.pure]
  by_cases hp : m.phase = MoltPhase.Live <;>
    by_cases hi : m.inflight_ops < MOLT_MAX_INFLIGHT <;>
    simp_all

theorem molt_cancel_op_bit_idempotent (m : MoltSlot) (bit : UInt8) :
    (molt_cancel_op_bit (molt_cancel_op_bit m bit).2 bit).1 = false := by
  unfold molt_cancel_op_bit
  dsimp only [Id.run, pure, Pure.pure]
  split
  · simp
  · rename_i hok
    simp only [Bool.not_eq_true', Bool.and_eq_false_iff, bne_eq_false_iff_eq, not_or] at hok
    rw [u8_or_and_self]
    simp [hok.1.1]

theorem molt_begin_drain_transition (m : MoltSlot) :
    (molt_begin_drain m).1 = true →
      m.phase = MoltPhase.Live ∧
      ((m.inflight_ops = 0 ∧ m.ops_mask = 0 → (molt_begin_drain m).2.phase = MoltPhase.Ready) ∧
       (¬(m.inflight_ops = 0 ∧ m.ops_mask = 0) →
          (molt_begin_drain m).2.phase = MoltPhase.Draining)) := by
  unfold molt_begin_drain
  dsimp only [Id.run, pure, Pure.pure]
  by_cases hp : m.phase = MoltPhase.Live <;>
    by_cases hi : m.inflight_ops = 0 <;>
    by_cases ho : m.ops_mask = 0 <;>
    simp_all

theorem molt_finish_op_decrements (m : MoltSlot) :
    (molt_finish_op m).1 = true →
      m.inflight_ops > 0 ∧
      (molt_finish_op m).2.inflight_ops = m.inflight_ops - 1 := by
  unfold molt_finish_op
  dsimp only [Id.run, pure, Pure.pure]
  by_cases hgt : m.inflight_ops > 0
  · simp only [hgt, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    split <;> rename_i hdr
    · simp only [Bool.and_eq_true, beq_iff_eq] at hdr
      simp [hdr.1.2]
    · simp
  · simp [hgt]

theorem molt_finish_op_promotes_draining_last (m : MoltSlot)
    (hp : m.phase = MoltPhase.Draining) (hi : m.inflight_ops = 1) (ho : m.ops_mask = 0) :
    (molt_finish_op m).1 = true ∧
    (molt_finish_op m).2.phase = MoltPhase.Ready ∧
    (molt_finish_op m).2.inflight_ops = 0 := by
  unfold molt_finish_op
  dsimp only [Id.run, pure, Pure.pure]
  simp [hp, hi, ho]

theorem molt_can_reclaim_iff (m : MoltSlot) :
    molt_can_reclaim m = true ↔
      m.phase = MoltPhase.Ready ∧ m.inflight_ops = 0 ∧ m.ops_mask = 0 := by
  unfold molt_can_reclaim
  dsimp only [Id.run, pure, Pure.pure]
  simp only [Bool.and_eq_true, beq_iff_eq]
  exact and_assoc

theorem molt_reclaim_transitions_and_bumps (m : MoltSlot) :
    (molt_reclaim m).1 = true →
      m.phase = MoltPhase.Ready ∧
      m.inflight_ops = 0 ∧
      m.ops_mask = 0 ∧
      (molt_reclaim m).2.phase = MoltPhase.Free ∧
      (molt_reclaim m).2.cancel_mask = 0 ∧
      (molt_reclaim m).2.generation = molt_next_gen m.generation ∧
      (molt_reclaim m).2.generation ≠ 0 ∧
      (molt_reclaim m).2.generation ≠ m.generation := by
  unfold molt_reclaim
  dsimp only [Id.run, pure, Pure.pure]
  cases hc : molt_can_reclaim m
  · simp
  · obtain ⟨hp, hi, ho⟩ := (molt_can_reclaim_iff m).mp hc
    simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    intro _
    exact ⟨hp, hi, ho, trivial, trivial, trivial, molt_next_gen_nonzero m.generation,
      molt_next_gen_advances m.generation⟩

theorem molt_has_op_iff (mask bit : UInt8) :
    molt_has_op mask bit = true ↔ (mask &&& bit) ≠ 0 := by
  unfold molt_has_op
  dsimp only [Id.run, pure, Pure.pure]
  exact bne_iff_ne

theorem molt_has_op_zero (mask : UInt8) :
    molt_has_op mask 0 = false ∧ molt_has_op 0 mask = false := by
  unfold molt_has_op
  dsimp only [Id.run, pure, Pure.pure]
  have h1 : mask &&& 0 = 0 := by
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i _; simp
  have h2 : 0 &&& mask = 0 := by
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i _; simp
  simp [h1, h2]

theorem molt_cancel_op_bit_spec (m : MoltSlot) (bit : UInt8) :
    ((molt_cancel_op_bit m bit).1 = true ↔
      bit ≠ 0 ∧ (m.ops_mask &&& bit) ≠ 0 ∧ (m.cancel_mask &&& bit) = 0) ∧
    ((molt_cancel_op_bit m bit).1 = true →
      (molt_cancel_op_bit m bit).2 = { m with cancel_mask := m.cancel_mask ||| bit }) ∧
    ((molt_cancel_op_bit m bit).1 = false →
      (molt_cancel_op_bit m bit).2 = m) := by
  unfold molt_cancel_op_bit
  dsimp only [Id.run, pure, Pure.pure]
  by_cases h : (((bit != 0) && ((m.ops_mask &&& bit) != 0)) && ((m.cancel_mask &&& bit) == 0)) = true
  · simp only [h, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    simp only [Bool.and_eq_true, bne_iff_ne, beq_iff_eq] at h
    refine ⟨⟨fun _ => ⟨h.1.1, h.1.2, h.2⟩, fun _ => trivial⟩, fun _ => trivial, ?_⟩
    intro hf; cases hf
  · have hf : (((bit != 0) && ((m.ops_mask &&& bit) != 0)) && ((m.cancel_mask &&& bit) == 0)) = false :=
      Bool.eq_false_iff.mpr h
    simp only [hf, Bool.not_false, ↓reduceIte]
    refine ⟨?_, ?_, ?_⟩
    · constructor
      · intro hc; cases hc
      · rintro ⟨h1, h2, h3⟩
        exact False.elim (h (by
          simp only [Bool.and_eq_true, bne_iff_ne, beq_iff_eq]
          exact ⟨⟨h1, h2⟩, h3⟩))
    · intro ht; cases ht
    · intro _; trivial

theorem molt_reclaim_rejects_leaves_unchanged (m : MoltSlot) :
    (molt_reclaim m).1 = false → (molt_reclaim m).2 = m := by
  unfold molt_reclaim
  dsimp only [Id.run, pure, Pure.pure]
  cases hc : molt_can_reclaim m <;> simp

end WingProofs.CoreMoltProps

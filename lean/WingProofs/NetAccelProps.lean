-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.NetAccel` (generated from net/accel.goose).
-- Covers non-zero 16-bit reactor slot generation wrap, io_uring TX slab disjointness and bounds
-- across all 256 small (4 KiB) + 64 large (32 KiB) registered buffers, and fail-closed token matching.
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.NetAccel

namespace WingProofs.NetAccelProps

open Hiss
open WingProofs.Gen.NetAccel

#guard next_reactor_slot_gen 0 == 1
#guard next_reactor_slot_gen 65535 == 1
#guard next_reactor_slot_gen 41 == 42
#guard uring_tx_buf_span (-1) == (0, 0)
#guard uring_tx_buf_span 0 == (0, 4096)
#guard uring_tx_buf_span 255 == (1044480, 4096)
#guard uring_tx_buf_span 256 == (1048576, 32768)
#guard uring_tx_buf_span 319 == (3112960, 32768)
#guard uring_tx_buf_span 320 == (0, 0)

-- `next_reactor_slot_gen` NEVER returns sentinel 0 across all 65536 UInt16 values.
theorem next_reactor_slot_gen_never_zero (cur : UInt16) :
    next_reactor_slot_gen cur ≠ 0 ∧
    next_reactor_slot_gen 0 = 1 ∧
    next_reactor_slot_gen 65535 = 1 := by
  refine ⟨?_, rfl, rfl⟩
  unfold next_reactor_slot_gen
  dsimp only [Id.run, pure, Pure.pure]
  by_cases h0 : cur = 0
  · subst h0; decide
  · by_cases hm : cur ≥ 65535
    · simp [hm]
    · have hlt : cur.toNat < 65535 := UInt16.lt_iff_toNat_lt.mp (UInt16.not_le.mp hm)
      simp only [beq_false_of_ne h0, hm, decide_false, Bool.or_false, Bool.false_eq_true, ↓reduceIte]
      intro hz
      have ht := congrArg UInt16.toNat hz
      rw [UInt16.toNat_add, show (1 : UInt16).toNat = 1 from rfl, Nat.mod_eq_of_lt (by omega)] at ht
      change cur.toNat + 1 = 0 at ht
      omega

-- Every small TX buffer (`0 ≤ bid < 256`) lies strictly in `[0, 1048576)` with size 4096,
-- every large TX buffer (`256 ≤ bid < 320`) lies strictly in `[1048576, 3145728)` with size 32768,
-- and any out-of-range buffer ID returns `(0, 0)`.
theorem uring_tx_buf_span_small_exact (bid : Int16)
    (hlo : 0 ≤ bid.toInt) (hhi : bid.toInt < 256) :
    (uring_tx_buf_span bid).1.toInt = bid.toInt * 4096 ∧
    (uring_tx_buf_span bid).2 = 4096 ∧
    (uring_tx_buf_span bid).1.toInt + (uring_tx_buf_span bid).2.toInt ≤ REACTOR_URING_LARGE_TX_BASE.toInt := by
  have hfin : ∀ k : Fin 256,
      let b : Int16 := Int16.ofInt k.val
      (uring_tx_buf_span b).1.toInt = (k.val : Int) * 4096 ∧
      (uring_tx_buf_span b).2 = 4096 := by
    intro k
    have hcheck : ∀ hi : Fin 16, ∀ lo : Fin 16,
        let idx := hi.val * 16 + lo.val
        let b : Int16 := Int16.ofInt idx
        let r := uring_tx_buf_span b
        (r.1 == Int64.ofInt (idx * 4096)) && (r.2 == 4096) := by decide
    have hc := hcheck ⟨k.val / 16, by omega⟩ ⟨k.val % 16, by omega⟩
    have hsplit : (k.val / 16) * 16 + k.val % 16 = k.val := by omega
    simp only [hsplit, Bool.and_eq_true, beq_iff_eq] at hc
    refine ⟨?_, hc.2⟩
    rw [hc.1]
    change (BitVec.ofInt 64 ((k.val * 4096 : Nat) : Int)).toInt = (k.val : Int) * 4096
    rw [BitVec.toInt_ofInt]
    unfold Int.bmod; dsimp only
    have hp : ((2 ^ 64 : Nat) : Int) = 18446744073709551616 := rfl
    rw [hp, Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]
    omega
  have hbid : bid = Int16.ofInt bid.toInt.toNat := by
    apply Int16.toBitVec_inj.mp; apply BitVec.eq_of_toInt_eq
    change bid.toInt = (BitVec.ofInt 16 (bid.toInt.toNat : Int)).toInt
    rw [BitVec.toInt_ofInt]
    unfold Int.bmod; dsimp only
    have hp : ((2 ^ 16 : Nat) : Int) = 65536 := rfl
    rw [hp, Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]
    omega
  have hr := hfin ⟨bid.toInt.toNat, by omega⟩
  rw [← hbid] at hr
  have htn : (bid.toInt.toNat : Int) = bid.toInt := Int.toNat_of_nonneg hlo
  dsimp only at hr
  have hbase : REACTOR_URING_LARGE_TX_BASE.toInt = 1048576 := by decide
  have h4096 : (4096 : Int64).toInt = 4096 := by decide
  refine ⟨by omega, hr.2, by rw [hr.2, h4096, hbase]; omega⟩

theorem uring_tx_buf_span_large_exact (bid : Int16)
    (hlo : 256 ≤ bid.toInt) (hhi : bid.toInt < 320) :
    (uring_tx_buf_span bid).1.toInt = 1048576 + (bid.toInt - 256) * 32768 ∧
    (uring_tx_buf_span bid).2 = 32768 ∧
    REACTOR_URING_LARGE_TX_BASE.toInt ≤ (uring_tx_buf_span bid).1.toInt ∧
    (uring_tx_buf_span bid).1.toInt + (uring_tx_buf_span bid).2.toInt ≤ 3145728 := by
  have hcheck : ∀ k : Fin 64,
      let b : Int16 := Int16.ofInt (256 + k.val)
      let r := uring_tx_buf_span b
      (r.1 == Int64.ofInt (1048576 + k.val * 32768)) && (r.2 == 32768) := by decide
  have hbid : bid = Int16.ofInt (256 + (bid.toInt - 256).toNat) := by
    apply Int16.toBitVec_inj.mp; apply BitVec.eq_of_toInt_eq
    change bid.toInt = (BitVec.ofInt 16 ((256 + (bid.toInt - 256).toNat : Nat) : Int)).toInt
    rw [BitVec.toInt_ofInt]
    unfold Int.bmod; dsimp only
    have hp : ((2 ^ 16 : Nat) : Int) = 65536 := rfl
    rw [hp, Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]
    omega
  have hc := hcheck ⟨(bid.toInt - 256).toNat, by omega⟩
  simp only [Bool.and_eq_true, beq_iff_eq] at hc
  rw [← hbid] at hc
  have h1 : (uring_tx_buf_span bid).1.toInt = 1048576 + (bid.toInt - 256) * 32768 := by
    have hto : ((bid.toInt - 256).toNat : Int) = bid.toInt - 256 := Int.toNat_of_nonneg (by omega)
    rw [hc.1]
    change (BitVec.ofInt 64 ((1048576 + (bid.toInt - 256).toNat * 32768 : Nat) : Int)).toInt = _
    rw [BitVec.toInt_ofInt]
    unfold Int.bmod; dsimp only
    have hp : ((2 ^ 64 : Nat) : Int) = 18446744073709551616 := rfl
    rw [hp, Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]
    omega
  have hbase : REACTOR_URING_LARGE_TX_BASE.toInt = 1048576 := by decide
  have h32k : (32768 : Int64).toInt = 32768 := by decide
  exact ⟨h1, hc.2, by omega, by rw [hc.2, h32k]; omega⟩

-- Distinct valid TX buffer IDs NEVER overlap in the registered io_uring slab.
theorem uring_tx_buf_span_pairwise_disjoint (b1 b2 : Int16)
    (hv1 : 0 ≤ b1.toInt ∧ b1.toInt < 320)
    (hv2 : 0 ≤ b2.toInt ∧ b2.toInt < 320)
    (hne : b1 ≠ b2) :
    (uring_tx_buf_span b1).1.toInt + (uring_tx_buf_span b1).2.toInt ≤ (uring_tx_buf_span b2).1.toInt ∨
    (uring_tx_buf_span b2).1.toInt + (uring_tx_buf_span b2).2.toInt ≤ (uring_tx_buf_span b1).1.toInt := by
  have hne_i : b1.toInt ≠ b2.toInt := fun h => hne (Int16.toBitVec_inj.mp (BitVec.eq_of_toInt_eq h))
  have hbase : REACTOR_URING_LARGE_TX_BASE.toInt = 1048576 := by decide
  have h4k : (4096 : Int64).toInt = 4096 := by decide
  have h32k : (32768 : Int64).toInt = 32768 := by decide
  by_cases h1 : b1.toInt < 256
  · have r1 := uring_tx_buf_span_small_exact b1 hv1.1 h1
    by_cases h2 : b2.toInt < 256
    · have r2 := uring_tx_buf_span_small_exact b2 hv2.1 h2
      rw [r1.2.1, r2.2.1, h4k]; omega
    · have r2 := uring_tx_buf_span_large_exact b2 (by omega) hv2.2
      exact Or.inl (by omega)
  · have r1 := uring_tx_buf_span_large_exact b1 (by omega) hv1.2
    by_cases h2 : b2.toInt < 256
    · have r2 := uring_tx_buf_span_small_exact b2 hv2.1 h2
      exact Or.inr (by omega)
    · have r2 := uring_tx_buf_span_large_exact b2 (by omega) hv2.2
      rw [r1.2.1, r2.2.1, h32k]; omega

-- Token matching rejects out-of-range slot indices (`token &&& 0xFFFF ≥ 2048`) without touching arrays.
theorem reactor_accel_match_token_rejects_oob (accel : ReactorAccelRuntime) (token : UInt64)
    (hoob : (token &&& REACTOR_ACCEL_SLOT_MASK).toNat ≥ 2048) :
    reactor_accel_match_token accel token = .ok (-1, false) := by
  unfold reactor_accel_match_token
  have hlt63 : (token &&& REACTOR_ACCEL_SLOT_MASK).toNat < 2 ^ 16 := by
    rw [UInt64.toNat_and, show REACTOR_ACCEL_SLOT_MASK.toNat = 2 ^ 16 - 1 from rfl,
      Nat.and_two_pow_sub_one_eq_mod]; exact Nat.mod_lt _ (by decide)
  have hcast_i : (Hiss.cast (token &&& REACTOR_ACCEL_SLOT_MASK) : Int64).toInt =
      ((token &&& REACTOR_ACCEL_SLOT_MASK).toNat : Int) := by
    rw [Hiss.cast_u64_i64_eq]
    change (token &&& REACTOR_ACCEL_SLOT_MASK).toBitVec.toInt = _
    have htn : (token &&& REACTOR_ACCEL_SLOT_MASK).toBitVec.toNat = (token &&& REACTOR_ACCEL_SLOT_MASK).toNat := rfl
    rw [BitVec.toInt_eq_toNat_cond, ite_eq_left (by omega)]
    rw [htn]
  have hnot_lt : ¬((Hiss.cast (token &&& REACTOR_ACCEL_SLOT_MASK) : Int64) < REACTOR_ACCEL_SLOTS) := by
    intro hlt
    have := Int64.lt_iff_toInt_lt.mp hlt
    have h2048 : REACTOR_ACCEL_SLOTS.toInt = 2048 := by decide
    omega
  simp only [hnot_lt, decide_false, Bool.and_false, Bool.false_eq_true, ↓reduceIte,
    bind, Except.bind, pure, Except.pure, Bool.not_false]

-- Token matching rejects sentinel generation 0 (prevents stale/uninitialized token acceptance).
theorem reactor_accel_match_token_rejects_zero_gen (accel : ReactorAccelRuntime) (token : UInt64)
    (hgen0 : (Hiss.cast ((Hiss.shr token REACTOR_ACCEL_GEN_SHIFT) &&& REACTOR_ACCEL_GEN_MASK) : UInt16) = 0)
    (hbounds : accel.slot_accel.size = 2048) :
    reactor_accel_match_token accel token = .ok (-1, false) := by
  unfold reactor_accel_match_token
  by_cases hr : ((Hiss.cast (token &&& REACTOR_ACCEL_SLOT_MASK) : Int64) >= 0) ∧
      ((Hiss.cast (token &&& REACTOR_ACCEL_SLOT_MASK) : Int64) < REACTOR_ACCEL_SLOTS)
  · have hge : 0 ≤ (Hiss.cast (token &&& REACTOR_ACCEL_SLOT_MASK) : Int64).toInt := by
      have h0 : (0 : Int64).toInt = 0 := rfl; exact Int64.le_iff_toInt_le.mp hr.1
    have hlt : (Hiss.cast (token &&& REACTOR_ACCEL_SLOT_MASK) : Int64).toInt.toNat < accel.slot_accel.size := by
      have h2048 : REACTOR_ACCEL_SLOTS.toInt = 2048 := by decide
      have hlt_i := Int64.lt_iff_toInt_lt.mp hr.2
      have htn := Int.toNat_of_nonneg hge
      omega
    simp only [hr.1, hr.2, decide_true, Bool.and_true, ↓reduceIte,
      Hiss.get_of_bounds accel.slot_accel _ hge hlt, bind, Except.bind, pure, Except.pure]
    cases accel.slot_accel[(Hiss.cast (token &&& REACTOR_ACCEL_SLOT_MASK) : Int64).toInt.toNat]
    · simp only [Bool.not_false, ↓reduceIte]
    · simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hgen0, bne_self_eq_false,
        Bool.not_false]
  · have hnot : (decide ((Hiss.cast (token &&& REACTOR_ACCEL_SLOT_MASK) : Int64) >= 0) &&
        decide ((Hiss.cast (token &&& REACTOR_ACCEL_SLOT_MASK) : Int64) < REACTOR_ACCEL_SLOTS)) = false := by
      cases hc : (decide ((Hiss.cast (token &&& REACTOR_ACCEL_SLOT_MASK) : Int64) >= 0) &&
          decide ((Hiss.cast (token &&& REACTOR_ACCEL_SLOT_MASK) : Int64) < REACTOR_ACCEL_SLOTS))
      · rfl
      · exfalso; simp only [Bool.and_eq_true, decide_eq_true_eq] at hc; exact hr hc
    simp only [hnot, Bool.false_eq_true, ↓reduceIte, bind, Except.bind, pure, Except.pure,
      Bool.not_false]

end WingProofs.NetAccelProps

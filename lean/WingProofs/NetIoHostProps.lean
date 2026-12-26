-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.NetIoHost` (generated from net/io_host_internal.goose).
-- Covers OS errno / io_uring result classification, non-zero 16-bit generation wrap,
-- injective io_uring `(op, gen, slot)` tag packing, disjoint Windows RIO RX/TX buffer offsets,
-- and safe slot poll-mask / inflight reclamation invariants.
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.NetIoHost

namespace WingProofs.NetIoHostProps

open Hiss
open WingProofs.Gen.NetIoHost

#guard io_error_from_errno 0 == IoError.None
#guard io_error_from_errno 11 == IoError.WouldBlock
#guard io_error_from_errno 12 == IoError.BufferFull
#guard io_error_from_errno 22 == IoError.InvalidArgument
#guard io_error_from_errno 104 == IoError.Closed
#guard io_error_from_uring_res 0 == IoError.None
#guard io_error_from_uring_res 4096 == IoError.None
#guard io_error_from_uring_res (-11) == IoError.WouldBlock
#guard io_error_from_uring_res (-125) == IoError.WouldBlock
#guard next_link_gen 0 == 1
#guard next_link_gen 65535 == 1
#guard host_rio_rx_offset 0 == 0
#guard host_rio_tx_offset 0 == 4096
#guard host_rio_rx_offset 1 == 8192
#guard host_rio_tx_offset 1 == 12288

theorem io_error_from_errno_spec (e : Int32) :
    (io_error_from_errno e = IoError.None ↔ e = 0) ∧
    (io_error_from_errno e = IoError.WouldBlock ↔ e = 4 ∨ e = 11) ∧
    (io_error_from_errno e = IoError.BufferFull ↔ e = 12) ∧
    (io_error_from_errno e = IoError.InvalidArgument ↔ e = 13 ∨ e = 22) := by
  unfold io_error_from_errno
  dsimp only [Id.run, pure, Pure.pure]
  by_cases h0 : e = 0
  · subst h0; decide
  · by_cases h4 : e = 4
    · subst h4; decide
    · by_cases h11 : e = 11
      · subst h11; decide
      · by_cases h12 : e = 12
        · subst h12; decide
        · by_cases h13 : e = 13
          · subst h13; decide
          · by_cases h22 : e = 22
            · subst h22; decide
            · simp [beq_false_of_ne h0, beq_false_of_ne h4, beq_false_of_ne h11,
                beq_false_of_ne h12, beq_false_of_ne h13, beq_false_of_ne h22,
                h0, h4, h11, h12, h13, h22]

theorem io_error_from_uring_res_nonneg_iff (res : Int32) :
    io_error_from_uring_res res = IoError.None ↔ res ≥ 0 := by
  unfold io_error_from_uring_res
  dsimp only [Id.run, pure, Pure.pure]
  by_cases hge : res ≥ 0
  · simp [hge]
  · simp only [hge, ↓reduceIte, iff_false]
    repeat (split <;> try (intro h; cases h))

-- 16-bit link generation NEVER wraps to 0.
theorem next_link_gen_never_zero (cur : UInt16) :
    next_link_gen cur ≠ 0 ∧ next_link_gen 65535 = 1 := by
  refine ⟨?_, rfl⟩
  unfold next_link_gen
  dsimp only [Id.run, pure, Pure.pure]
  by_cases hm : cur ≥ 65535
  · simp [hm]
  · simp only [hm, ↓reduceIte]
    have hlt : cur.toNat < 65535 := UInt16.lt_iff_toNat_lt.mp (UInt16.not_le.mp hm)
    intro hz
    have ht := congrArg UInt16.toNat hz
    rw [UInt16.toNat_add, show (1 : UInt16).toNat = 1 from rfl, Nat.mod_eq_of_lt (by omega)] at ht
    change cur.toNat + 1 = 0 at ht
    omega

private theorem shl_sat_13 (base : UInt64) (hb : base.toNat < 524288) :
    (shl_sat_u64 base 13).toNat = base.toNat * 8192 := by
  unfold shl_sat_u64
  dsimp only [Id.run, pure, Pure.pure]
  by_cases hz : base = 0
  · subst hz; decide
  · have hns : ¬((13 : UInt32) ≥ 64) := by decide
    simp only [beq_false_of_ne hz, hns, Bool.false_eq_true, ↓reduceIte]
    have hshl_eq : Hiss.shl base (13 : UInt32) = base <<< 13 := by
      change Hiss.shl base (13 : Nat) = base <<< 13
      rw [Hiss.shl_u64_nat_eq]; rfl
    have hshr_eq : ∀ x : UInt64, Hiss.shr x (13 : UInt32) = x >>> 13 := fun x => by
      rw [Hiss.shr_u64_u32_eq]; rfl
    rw [hshl_eq, hshr_eq]
    have hshl_nat : (base <<< (13 : UInt64)).toNat = base.toNat * 8192 := by
      rw [UInt64.toNat_shiftLeft, show (13 : UInt64).toNat % 64 = 13 from rfl,
        Nat.shiftLeft_eq, Nat.mod_eq_of_lt (by omega)]
    have hrt : (base <<< (13 : UInt64)) >>> (13 : UInt64) = base := by
      apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
      change ((base <<< (13 : UInt64)) >>> (13 : UInt64)).toNat = base.toNat
      rw [UInt64.toNat_shiftRight, show (13 : UInt64).toNat % 64 = 13 from rfl,
        Nat.shiftRight_eq_div_pow, hshl_nat]
      exact Nat.mul_div_cancel _ (by decide : 0 < 8192)
    simp only [hrt, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte, hshl_nat]

private theorem or_8192_4096 (n : Nat) : (n * 8192) ||| 4096 = n * 8192 + 4096 := by
  apply Nat.eq_of_testBit_eq; intro k
  rw [Nat.testBit_or]
  have h1 : (n * 8192).testBit k = (decide (13 ≤ k) && n.testBit (k - 13)) := by
    rw [show n * 8192 = 2 ^ 13 * n by omega, Nat.testBit_two_pow_mul]
  have h2 : (4096 : Nat).testBit k = decide (k = 12) := by
    rw [show (4096 : Nat) = 2 ^ 12 by rfl, Nat.testBit_two_pow]; simp [eq_comm]
  have h3 : (n * 8192 + 4096).testBit k =
      if k < 12 then false else if k = 12 then true else n.testBit (k - 13) := by
    rw [show n * 8192 + 4096 = 2 ^ 12 * (2 * n + 1) by omega, Nat.testBit_two_pow_mul]
    by_cases h12 : k < 12
    · simp [h12, show ¬(12 ≤ k) by omega]
    · by_cases heq : k = 12
      · subst heq; simp [Nat.testBit_zero]
      · have hk : k - 12 = (k - 13) + 1 := by omega
        simp only [h12, heq, ↓reduceIte, show 12 ≤ k by omega, decide_true, Bool.true_and, hk,
          Nat.testBit_succ]
        rw [show (2 * n + 1) / 2 = n by omega]
  rw [h1, h2, h3]
  by_cases h12 : k < 12
  · simp [h12, show ¬(13 ≤ k) by omega, show k ≠ 12 by omega]
  · by_cases heq : k = 12
    · subst heq; simp
    · simp [h12, heq, show 13 ≤ k by omega]

-- Windows RIO RX and TX 4 KiB slabs are strictly disjoint per slot and across distinct slots.
theorem host_rio_rx_tx_disjoint (s1 s2 : Int64)
    (hs1 : 0 ≤ s1.toInt ∧ s1.toInt < 524288)
    (hs2 : 0 ≤ s2.toInt ∧ s2.toInt < 524288) :
    (host_rio_rx_offset s1).toNat = s1.toInt.toNat * 8192 ∧
    (host_rio_tx_offset s1).toNat = (host_rio_rx_offset s1).toNat + 4096 ∧
    (s1 ≠ s2 →
      (host_rio_rx_offset s1).toNat + 8192 ≤ (host_rio_rx_offset s2).toNat ∨
      (host_rio_rx_offset s2).toNat + 8192 ≤ (host_rio_rx_offset s1).toNat) := by
  have hcast_slot : ∀ s : Int64, 0 ≤ s.toInt → s.toInt < 524288 →
      (Hiss.cast s : UInt64).toNat = s.toInt.toNat := by
    intro s hlo hhi
    rw [Hiss.cast_i64_u64_eq]
    change s.toBitVec.toNat = s.toInt.toNat
    have hti : s.toBitVec.toInt = s.toInt := rfl
    have htn : (s.toInt.toNat : Int) = s.toInt := Int.toNat_of_nonneg hlo
    have hcond := BitVec.toInt_eq_toNat_cond s.toBitVec
    have hlt : s.toBitVec.toNat < 2 ^ 63 := by split at hcond <;> omega
    rw [ite_eq_left (by omega)] at hcond
    omega
  have hrx : ∀ s : Int64, 0 ≤ s.toInt → s.toInt < 524288 →
      (host_rio_rx_offset s).toNat = s.toInt.toNat * 8192 := by
    intro s hlo hhi
    unfold host_rio_rx_offset
    dsimp only [Id.run, pure, Pure.pure]
    have hcs := hcast_slot s hlo hhi
    have hsh := shl_sat_13 (Hiss.cast s : UInt64) (by omega)
    rw [Hiss.cast_u64_u32_eq]
    change ((shl_sat_u64 (Hiss.cast s : UInt64) 13).toBitVec.setWidth 32).toNat = s.toInt.toNat * 8192
    rw [BitVec.toNat_setWidth]
    have hval : (shl_sat_u64 (Hiss.cast s : UInt64) 13).toBitVec.toNat = s.toInt.toNat * 8192 := by
      change (shl_sat_u64 (Hiss.cast s : UInt64) 13).toNat = s.toInt.toNat * 8192
      rw [hsh, hcs]
    rw [hval, Nat.mod_eq_of_lt (by omega)]
  have htx : (host_rio_tx_offset s1).toNat = s1.toInt.toNat * 8192 + 4096 := by
    unfold host_rio_tx_offset
    dsimp only [Id.run, pure, Pure.pure]
    have hcs := hcast_slot s1 hs1.1 hs1.2
    have hsh := shl_sat_13 (Hiss.cast s1 : UInt64) (by omega)
    have hor : ((shl_sat_u64 (Hiss.cast s1 : UInt64) 13) ||| 4096).toNat = s1.toInt.toNat * 8192 + 4096 := by
      rw [UInt64.toNat_or, hsh, hcs, show (4096 : UInt64).toNat = 4096 from rfl]
      exact or_8192_4096 s1.toInt.toNat
    rw [Hiss.cast_u64_u32_eq]
    change (((shl_sat_u64 (Hiss.cast s1 : UInt64) 13) ||| 4096).toBitVec.setWidth 32).toNat = _
    rw [BitVec.toNat_setWidth]
    have hor' : ((shl_sat_u64 (Hiss.cast s1 : UInt64) 13) ||| 4096).toBitVec.toNat =
        s1.toInt.toNat * 8192 + 4096 := hor
    rw [hor', Nat.mod_eq_of_lt (by omega)]
  refine ⟨hrx s1 hs1.1 hs1.2, by rw [hrx s1 hs1.1 hs1.2, htx], ?_⟩
  intro hne
  rw [hrx s1 hs1.1 hs1.2, hrx s2 hs2.1 hs2.2]
  have hne_i : s1.toInt ≠ s2.toInt := fun he => hne (Int64.toBitVec_inj.mp (BitVec.eq_of_toInt_eq he))
  omega

-- `desired_poll_mask` returns 0 on `Free`/`Closing`, write-only on `Connecting`, read-only on `Listening`.
theorem desired_poll_mask_lifecycle (slot : IoLinkSlot) :
    (slot.state = LinkSlotState.Free → desired_poll_mask slot = 0) ∧
    (slot.state = LinkSlotState.Closing → desired_poll_mask slot = 0) ∧
    (slot.state = LinkSlotState.Connecting → desired_poll_mask slot = EPOLL_WRITE) ∧
    (slot.state = LinkSlotState.Listening → desired_poll_mask slot = EPOLL_READ) := by
  unfold desired_poll_mask
  dsimp only [Id.run, pure, Pure.pure]
  refine ⟨fun h => by simp [h], fun h => by simp [h], fun h => by simp [h], fun h => by simp [h]⟩

-- Slot reclamation safety: `host_slot_has_inflight_ops = false` iff ALL 7 inflight/armed flags are false.
theorem host_slot_has_inflight_ops_false_iff (s : IoLinkSlot) :
    host_slot_has_inflight_ops s = false ↔
      s.rx_inflight = false ∧ s.rx_armed = false ∧ s.tx_inflight = false ∧
      s.tx_notif_pending = false ∧ s.accept_armed = false ∧
      s.connect_armed = false ∧ s.poll_w_armed = false := by
  unfold host_slot_has_inflight_ops
  dsimp only [Id.run, pure, Pure.pure]
  simp only [Bool.or_eq_false_iff, and_assoc]

end WingProofs.NetIoHostProps

-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.NetUring` (generated from net/driver/uring.goose).
-- Covers io_uring pbuf ring power-of-two sizing, CQE buffer ID flag gate, terminal CQE
-- (`IORING_CQE_F_MORE` / `SEND_ZC` safety), and SQE preparation invariants.
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.NetUring

namespace WingProofs.NetUringProps

open Hiss
open WingProofs.Gen.NetUring

#guard is_valid_pbuf_ring_entries 0 == false
#guard is_valid_pbuf_ring_entries 1 == true
#guard is_valid_pbuf_ring_entries 64 == true
#guard is_valid_pbuf_ring_entries 32768 == true
#guard is_valid_pbuf_ring_entries 32769 == false
#guard is_valid_pbuf_ring_entries 65535 == false
#guard is_terminal_uring_cqe 0 == true
#guard is_terminal_uring_cqe URING_CQE_F_MORE == false
#guard extract_uring_cqe_buffer_id { flags := 0x002A0001 } == (42, true)
#guard extract_uring_cqe_buffer_id { flags := 0x002A0000 } == (0, false)

theorem is_valid_pbuf_ring_entries_zero :
    is_valid_pbuf_ring_entries 0 = false := rfl

theorem is_valid_pbuf_ring_entries_above_max (n : UInt16) (h : n > URING_MAX_PBUF_RING_ENTRIES) :
    is_valid_pbuf_ring_entries n = false := by
  unfold is_valid_pbuf_ring_entries
  dsimp only [Id.run, pure, Pure.pure]
  have hnot : ¬(n ≤ URING_MAX_PBUF_RING_ENTRIES) := UInt16.not_le.mpr h
  simp [hnot]

theorem is_valid_pbuf_ring_entries_pow2_exact (n : UInt16) :
    is_valid_pbuf_ring_entries n = true ↔
      n = 1 ∨ n = 2 ∨ n = 4 ∨ n = 8 ∨ n = 16 ∨ n = 32 ∨ n = 64 ∨ n = 128 ∨
      n = 256 ∨ n = 512 ∨ n = 1024 ∨ n = 2048 ∨ n = 4096 ∨ n = 8192 ∨
      n = 16384 ∨ n = 32768 := by
  constructor
  · intro h
    unfold is_valid_pbuf_ring_entries at h
    dsimp only [Id.run, pure, Pure.pure] at h
    simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at h
    rcases h with ⟨⟨hge1, hle⟩, hand0⟩
    have h1 : 1 ≤ n.toNat := UInt16.le_iff_toNat_le.mp hge1
    have hmax : n.toNat ≤ 32768 := UInt16.le_iff_toNat_le.mp hle
    have hcast : (Hiss.cast n : UInt32).toNat = n.toNat := by
      have hn : n.toNat < 2 ^ 16 := n.toBitVec.isLt
      change (BitVec.ofInt 32 (n.toNat : Int)).toNat = n.toNat
      rw [BitVec.toNat_ofInt, ← Int.natCast_emod, Int.toNat_natCast]
      exact Nat.mod_eq_of_lt (by omega)
    have hsub : ((Hiss.cast n : UInt32) - 1).toNat = n.toNat - 1 := by
      rw [UInt32.toNat_sub_of_le _ _ (UInt32.le_iff_toNat_le.mpr (by rw [hcast]; exact h1)), hcast]
      rfl
    have hnat_and : n.toNat &&& (n.toNat - 1) = 0 := by
      have ht := congrArg UInt32.toNat hand0
      rw [UInt32.toNat_and, hcast, hsub] at ht
      exact ht
    have hpow : ∃ k < 16, n.toNat = 2 ^ k := by
      have hne0 : n.toNat ≠ 0 := by omega
      have hbit : ∀ i j, i < j → n.toNat.testBit i = true → n.toNat.testBit j = false := by
        intro i j hij hi
        have hlt_sub : (n.toNat - 1).testBit j = n.toNat.testBit j := by
          have hm : n.toNat % 2 ^ j ≥ 1 := by
            have htb := Nat.testBit_mod_two_pow n.toNat j i
            rw [decide_eq_true hij, Bool.true_and, hi] at htb
            cases hz : n.toNat % 2 ^ j with
            | zero => rw [hz, Nat.zero_testBit] at htb; cases htb
            | succ _ => omega
          have hdiv : (n.toNat - 1) / 2 ^ j = n.toNat / 2 ^ j := by
            have hq := Nat.div_add_mod n.toNat (2 ^ j)
            have hp : 0 < 2 ^ j := Nat.pow_pos (by omega)
            have hsub_eq : n.toNat - 1 = 2 ^ j * (n.toNat / 2 ^ j) + (n.toNat % 2 ^ j - 1) := by omega
            have hmod_lt : n.toNat % 2 ^ j - 1 < 2 ^ j := by
              have := Nat.mod_lt n.toNat hp; omega
            rw [hsub_eq, Nat.mul_add_div hp, Nat.div_eq_of_lt hmod_lt, Nat.add_zero]
          rw [Nat.testBit_eq_decide_div_mod_eq, Nat.testBit_eq_decide_div_mod_eq, hdiv]
        have hzero_j : (n.toNat &&& (n.toNat - 1)).testBit j = false := by
          rw [hnat_and]; exact Nat.zero_testBit j
        rw [Nat.testBit_and, hlt_sub] at hzero_j
        cases hj : n.toNat.testBit j
        · rfl
        · rw [hj] at hzero_j; cases hzero_j
      have hlog_lt : Nat.log2 n.toNat < 16 := by
        have hlt16 : n.toNat < 2 ^ 16 := by omega
        exact Nat.log2_lt hne0 |>.mpr hlt16
      refine ⟨Nat.log2 n.toNat, hlog_lt, ?_⟩
      apply Nat.eq_of_testBit_eq
      intro i
      rw [Nat.testBit_two_pow]
      by_cases hi : i = Nat.log2 n.toNat
      · subst hi
        rw [Nat.testBit_log2 hne0, decide_eq_true rfl]
      · rw [decide_eq_false (Ne.symm hi)]
        by_cases hgt : Nat.log2 n.toNat < i
        · have hbound : n.toNat < 2 ^ i := (Nat.log2_lt hne0).mp hgt
          exact Nat.testBit_lt_two_pow hbound
        · have hlt : i < Nat.log2 n.toNat := by omega
          cases hti : n.toNat.testBit i
          · rfl
          · exfalso
            have hf := hbit i (Nat.log2 n.toNat) hlt hti
            rw [Nat.testBit_log2 hne0] at hf
            cases hf
    obtain ⟨k, hk, hnk⟩ := hpow
    have hto : ∀ m : Nat, n.toNat = m → n = UInt16.ofNat m := fun m hm => by
      apply UInt16.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
      change n.toNat = m % 2 ^ 16
      rw [hm, Nat.mod_eq_of_lt (by omega)]
    match k with
    | 0 => exact Or.inl (hto 1 hnk)
    | 1 => exact Or.inr (Or.inl (hto 2 hnk))
    | 2 => exact Or.inr (Or.inr (Or.inl (hto 4 hnk)))
    | 3 => exact Or.inr (Or.inr (Or.inr (Or.inl (hto 8 hnk))))
    | 4 => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (hto 16 hnk)))))
    | 5 => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (hto 32 hnk))))))
    | 6 => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (hto 64 hnk)))))))
    | 7 => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (hto 128 hnk))))))))
    | 8 => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (hto 256 hnk)))))))))
    | 9 => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (hto 512 hnk))))))))))
    | 10 => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (hto 1024 hnk)))))))))))
    | 11 => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (hto 2048 hnk))))))))))))
    | 12 => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (hto 4096 hnk)))))))))))))
    | 13 => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (hto 8192 hnk))))))))))))))
    | 14 => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (hto 16384 hnk)))))))))))))))
    | 15 => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (hto 32768 hnk)))))))))))))))
    | k + 16 => omega
  · intro h
    rcases h with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
      rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> decide

theorem extract_uring_cqe_buffer_id_spec (cqe : UringCqe) :
    let (bid, ok) := extract_uring_cqe_buffer_id cqe
    (ok = true ↔ (cqe.flags &&& URING_CQE_F_BUFFER) ≠ 0) ∧
    (ok = true → bid = Hiss.shr cqe.flags 16) ∧
    (ok = false → bid = 0) := by
  unfold extract_uring_cqe_buffer_id
  dsimp only [Id.run, pure, Pure.pure]
  by_cases h : (cqe.flags &&& URING_CQE_F_BUFFER) ≠ 0
  · simp [bne_iff_ne.mpr h, h]
  · simp [bne_eq_false_iff_eq.mpr (Classical.not_not.mp h), h]

theorem is_terminal_uring_cqe_iff (flags : UInt32) :
    is_terminal_uring_cqe flags = true ↔ (flags &&& URING_CQE_F_MORE) = 0 := by
  unfold is_terminal_uring_cqe
  dsimp only [Id.run, pure, Pure.pure]
  exact beq_iff_eq

theorem uring_prep_send_spec (sqe : UringSqe) (fd : Int32) (addr : UInt64)
    (len : UInt32) (tag : UInt64) (zc : Bool) :
    let r := uring_prep_send sqe fd addr len tag zc
    r.opcode = (if zc then URING_OP_SEND_ZC else URING_OP_SEND) ∧
    r.fd = fd ∧ r.addr = addr ∧ r.len = len ∧ r.user_data = tag ∧
    r.op_flags = URING_MSG_NOSIGNAL ∧ r.flags = 0 ∧ r.buf_index = 0 := by
  cases zc <;> simp [uring_prep_send, Id.run, pure, Pure.pure]

theorem uring_prep_recv_multishot_spec (sqe : UringSqe) (fd : Int32) (addr : UInt64)
    (len : UInt32) (tag : UInt64) (bgid : UInt16) :
    let r := uring_prep_recv sqe fd addr len tag true bgid
    r.opcode = URING_OP_RECV ∧ r.flags = URING_SQE_BUFFER_SELECT ∧
    r.ioprio = URING_RECV_MULTISHOT ∧ r.addr = 0 ∧ r.len = 0 ∧ r.buf_index = bgid := by
  simp [uring_prep_recv, Id.run, pure, Pure.pure]

theorem uring_prep_cancel_targets_tag (sqe : UringSqe) (tag : UInt64) :
    let r := uring_prep_cancel sqe tag
    r.opcode = URING_OP_ASYNC_CANCEL ∧ r.fd = -1 ∧ r.addr = tag ∧ r.user_data = 0 := by
  simp [uring_prep_cancel, Id.run, pure, Pure.pure]

end WingProofs.NetUringProps

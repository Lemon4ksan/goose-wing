-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.NetAfXdp` (generated from net/driver/af_xdp.goose).
-- Covers AF_XDP UMEM frame-span bounds, chunk-boundary isolation, and fill-ring alignment.
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.NetAfXdp

namespace WingProofs.NetAfXdpProps

open Hiss
open WingProofs.Gen.NetAfXdp

#guard xsk_is_loopback_fd 0x40000000 == true
#guard xsk_is_loopback_fd 0x3FFFFFFF == false
#guard xsk_validate_umem_span 8192 2048 0 1500 == .ok true
#guard xsk_validate_umem_span 8192 2048 2000 100 == .ok false -- crosses 2048 chunk boundary
#guard xsk_validate_umem_span 8192 2048 8000 500 == .ok false -- exceeds umem_len
#guard xsk_validate_fill_offset 8192 2048 6144 == .ok true
#guard xsk_validate_fill_offset 8192 2048 6145 == .ok false -- unaligned
#guard xsk_validate_fill_offset 8192 2048 8192 == .ok false -- past end

private theorem emod_u64_ok (a b : UInt64) (hb : b > 0) :
    Hiss.emod a b = .ok (UInt64.ofNat (a.toNat % b.toNat)) := by
  have hpos : 0 < b.toNat := UInt64.lt_iff_toNat_lt.mp hb
  rw [Hiss.emod_of_ne_zero_uint a b (by simp; omega)]
  apply congrArg Except.ok
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
  change (BitVec.ofInt 64 (Int.emod (a.toNat : Int) (b.toNat : Int))).toNat =
    (a.toNat % b.toNat) % 2 ^ 64
  rw [show Int.emod (a.toNat : Int) (b.toNat : Int) = ((a.toNat % b.toNat : Nat) : Int) from
    (Int.natCast_emod a.toNat b.toNat).symm, BitVec.ofInt_natCast, BitVec.toNat_ofNat]

theorem xsk_is_loopback_fd_iff (fd : Int64) :
    xsk_is_loopback_fd fd = true ↔ fd ≥ XSK_LOOPBACK_FD_BASE := by
  unfold xsk_is_loopback_fd
  dsimp only [Id.run, pure, Pure.pure]
  exact decide_eq_true_iff

theorem new_af_xdp_socket_closed_defaults :
    new_af_xdp_socket.fd = -1 ∧
    new_af_xdp_socket.is_bound = false ∧
    new_af_xdp_socket.rings_mapped = false ∧
    new_af_xdp_socket.gen = 0 := by
  exact ⟨rfl, rfl, rfl, rfl⟩

theorem xsk_validate_umem_span_iff (umem_len : UInt64) (chunk_size : UInt32)
    (addr span_len : UInt64) :
    let csz := (Hiss.cast chunk_size : UInt64)
    let max_frame := if csz > 0 && csz < 2048 then csz else 2048
    xsk_validate_umem_span umem_len chunk_size addr span_len =
      .ok (decide (
        0 < umem_len.toNat ∧
        span_len.toNat ≤ max_frame.toNat ∧
        addr.toNat + span_len.toNat ≤ umem_len.toNat ∧
        (0 < csz.toNat → addr.toNat % csz.toNat + span_len.toNat ≤ csz.toNat))) := by
  unfold xsk_validate_umem_span
  dsimp only
  generalize (Hiss.cast chunk_size : UInt64) = csz
  generalize (if csz > 0 && csz < 2048 then csz else 2048) = max_frame
  by_cases hum : umem_len > 0
  · have hupos : 0 < umem_len.toNat := UInt64.lt_iff_toNat_lt.mp hum
    simp only [hum, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    by_cases h1 : (span_len <= max_frame && addr <= umem_len) && span_len <= umem_len - addr
    · simp only [Bool.and_eq_true, decide_eq_true_eq] at h1
      have hsp_mf : span_len.toNat ≤ max_frame.toNat := UInt64.le_iff_toNat_le.mp h1.1.1
      have hsub : (umem_len - addr).toNat = umem_len.toNat - addr.toNat :=
        UInt64.toNat_sub_of_le umem_len addr h1.1.2
      have hsum : addr.toNat + span_len.toNat ≤ umem_len.toNat := by
        have h12 := UInt64.le_iff_toNat_le.mp h1.1.2
        have h2 := UInt64.le_iff_toNat_le.mp h1.2
        omega
      simp only [h1.1.1, h1.1.2, h1.2, decide_true, Bool.and_true, Bool.not_true,
        Bool.false_eq_true, ↓reduceIte]
      by_cases hcsz : csz > 0
      · have hcpos : 0 < csz.toNat := UInt64.lt_iff_toNat_lt.mp hcsz
        have hmod := emod_u64_ok addr csz hcsz
        have hmlt : addr.toNat % csz.toNat < csz.toNat := Nat.mod_lt _ hcpos
        have hoff_nat : (UInt64.ofNat (addr.toNat % csz.toNat)).toNat = addr.toNat % csz.toNat := by
          rw [UInt64.toNat_ofNat', Nat.mod_eq_of_lt (Nat.lt_trans hmlt csz.toBitVec.isLt)]
        have hsubc : (csz - UInt64.ofNat (addr.toNat % csz.toNat)).toNat =
            csz.toNat - addr.toNat % csz.toNat := by
          rw [UInt64.toNat_sub_of_le _ _ (UInt64.le_iff_toNat_le.mpr (by omega)), hoff_nat]
        simp only [hcsz, ↓reduceIte, hmod, bind, Except.bind, pure, Except.pure]
        by_cases hcfit : span_len <= csz - UInt64.ofNat (addr.toNat % csz.toNat)
        · have hcf : addr.toNat % csz.toNat + span_len.toNat ≤ csz.toNat := by
            have := UInt64.le_iff_toNat_le.mp hcfit; omega
          simp only [hcfit, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
            hupos, hsp_mf, hsum, hcf, implies_true, and_self]
        · have hncf : ¬(addr.toNat % csz.toNat + span_len.toNat ≤ csz.toNat) := by
            intro hle; apply hcfit; exact UInt64.le_iff_toNat_le.mpr (by omega)
          have hfalse : ¬(0 < umem_len.toNat ∧ span_len.toNat ≤ max_frame.toNat ∧
              addr.toNat + span_len.toNat ≤ umem_len.toNat ∧
              (0 < csz.toNat → addr.toNat % csz.toNat + span_len.toNat ≤ csz.toNat)) :=
            fun h => hncf (h.2.2.2 hcpos)
          simp only [show decide (span_len <= csz - UInt64.ofNat (addr.toNat % csz.toNat)) = false
              from decide_eq_false hcfit,
            Bool.not_false, ↓reduceIte, decide_eq_false hfalse]
      · have hc0 : ¬(0 < csz.toNat) := fun hp => hcsz (UInt64.lt_iff_toNat_lt.mpr hp)
        have htrue :
            0 < umem_len.toNat ∧ span_len.toNat ≤ max_frame.toNat ∧
            addr.toNat + span_len.toNat ≤ umem_len.toNat ∧
            (0 < csz.toNat → addr.toNat % csz.toNat + span_len.toNat ≤ csz.toNat) :=
          ⟨hupos, hsp_mf, hsum, fun hp => absurd hp hc0⟩
        rw [ite_eq_right hcsz]
        simp only [pure, Except.pure, decide_eq_true htrue]
    · have hf_bool : ((span_len <= max_frame && addr <= umem_len) && span_len <= umem_len - addr) = false :=
        Bool.eq_false_iff.mpr h1
      have hfalse : ¬(0 < umem_len.toNat ∧ span_len.toNat ≤ max_frame.toNat ∧
          addr.toNat + span_len.toNat ≤ umem_len.toNat ∧
          (0 < csz.toNat → addr.toNat % csz.toNat + span_len.toNat ≤ csz.toNat)) := by
        rintro ⟨_, hmf, hsum, _⟩
        apply h1
        have haddr_le : addr <= umem_len := UInt64.le_iff_toNat_le.mpr (by omega)
        have hsub : (umem_len - addr).toNat = umem_len.toNat - addr.toNat :=
          UInt64.toNat_sub_of_le umem_len addr haddr_le
        simp only [Bool.and_eq_true, decide_eq_true_eq]
        exact ⟨⟨UInt64.le_iff_toNat_le.mpr hmf, haddr_le⟩,
          UInt64.le_iff_toNat_le.mpr (by omega)⟩
      simp only [hf_bool, Bool.not_false, ↓reduceIte, pure, Except.pure, decide_eq_false hfalse]
  · have hu0 : ¬(0 < umem_len.toNat) := fun hp => hum (UInt64.lt_iff_toNat_lt.mpr hp)
    simp only [show decide (umem_len > 0) = false from decide_eq_false hum,
      Bool.not_false, ↓reduceIte, pure, Except.pure, hu0, false_and, decide_false]

theorem xsk_validate_fill_offset_iff (umem_len : UInt64) (chunk_size : UInt32) (offset : UInt64) :
    let csz := (Hiss.cast chunk_size : UInt64)
    xsk_validate_fill_offset umem_len chunk_size offset =
      .ok (decide (
        0 < umem_len.toNat ∧
        offset.toNat ≤ umem_len.toNat ∧
        (0 < csz.toNat →
          offset.toNat % csz.toNat = 0 ∧
          offset.toNat + csz.toNat ≤ umem_len.toNat))) := by
  unfold xsk_validate_fill_offset
  rw [xsk_validate_umem_span_iff umem_len chunk_size offset 0]
  dsimp only
  generalize (Hiss.cast chunk_size : UInt64) = csz
  simp only [bind, Except.bind, pure, Except.pure]
  have hz : (0 : UInt64).toNat = 0 := rfl
  by_cases hbase : 0 < umem_len.toNat ∧ offset.toNat ≤ umem_len.toNat
  · have hspan :
        0 < umem_len.toNat ∧
        (0 : UInt64).toNat ≤ (if csz > 0 && csz < 2048 then csz else 2048).toNat ∧
        offset.toNat + (0 : UInt64).toNat ≤ umem_len.toNat ∧
        (0 < csz.toNat → offset.toNat % csz.toNat + (0 : UInt64).toNat ≤ csz.toNat) :=
      ⟨hbase.1, Nat.zero_le _, by omega, fun hp => by
        have := Nat.mod_lt offset.toNat hp; omega⟩
    simp only [decide_eq_true hspan, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    by_cases hcsz : csz > 0
    · have hcpos : 0 < csz.toNat := UInt64.lt_iff_toNat_lt.mp hcsz
      have hmod := emod_u64_ok offset csz hcsz
      have hmlt : offset.toNat % csz.toNat < csz.toNat := Nat.mod_lt _ hcpos
      have hoff_nat : (UInt64.ofNat (offset.toNat % csz.toNat)).toNat = offset.toNat % csz.toNat := by
        rw [UInt64.toNat_ofNat', Nat.mod_eq_of_lt (Nat.lt_trans hmlt csz.toBitVec.isLt)]
      simp only [hcsz, ↓reduceIte, hmod]
      by_cases hok :
          (((UInt64.ofNat (offset.toNat % csz.toNat) == 0) && (csz <= umem_len)) &&
            (offset <= umem_len - csz)) = true
      · simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hok
        have hrem0 : offset.toNat % csz.toNat = 0 := by
          have := congrArg UInt64.toNat hok.1.1; rw [hoff_nat] at this; exact this
        have hsub : (umem_len - csz).toNat = umem_len.toNat - csz.toNat :=
          UInt64.toNat_sub_of_le umem_len csz hok.1.2
        have hfit : offset.toNat + csz.toNat ≤ umem_len.toNat := by
          have h12 := UInt64.le_iff_toNat_le.mp hok.1.2
          have h2 := UInt64.le_iff_toNat_le.mp hok.2
          omega
        have htrue : 0 < umem_len.toNat ∧ offset.toNat ≤ umem_len.toNat ∧
            (0 < csz.toNat → offset.toNat % csz.toNat = 0 ∧
              offset.toNat + csz.toNat ≤ umem_len.toNat) :=
          ⟨hbase.1, hbase.2, fun _ => ⟨hrem0, hfit⟩⟩
        simp only [hok.1.1, hok.1.2, hok.2, beq_self_eq_true, decide_true, Bool.and_true,
          Bool.not_true, Bool.false_eq_true, ↓reduceIte, decide_eq_true htrue]
      · have hf_b := Bool.eq_false_iff.mpr hok
        have hfalse : ¬(0 < umem_len.toNat ∧ offset.toNat ≤ umem_len.toNat ∧
            (0 < csz.toNat → offset.toNat % csz.toNat = 0 ∧
              offset.toNat + csz.toNat ≤ umem_len.toNat)) := by
          rintro ⟨_, _, hc⟩
          obtain ⟨hrem0, hfit⟩ := hc hcpos
          apply hok
          have hcu : csz <= umem_len := UInt64.le_iff_toNat_le.mpr (by omega)
          have hsub : (umem_len - csz).toNat = umem_len.toNat - csz.toNat :=
            UInt64.toNat_sub_of_le umem_len csz hcu
          have hb0 : UInt64.ofNat (offset.toNat % csz.toNat) = 0 := by
            apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
            change (UInt64.ofNat (offset.toNat % csz.toNat)).toNat = 0
            rw [hoff_nat, hrem0]
          simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq]
          exact ⟨⟨hb0, hcu⟩, UInt64.le_iff_toNat_le.mpr (by omega)⟩
        simp only [hf_b, Bool.not_false, ↓reduceIte, decide_eq_false hfalse]
    · have hc0 : ¬(0 < csz.toNat) := fun hp => hcsz (UInt64.lt_iff_toNat_lt.mpr hp)
      have htrue : 0 < umem_len.toNat ∧ offset.toNat ≤ umem_len.toNat ∧
          (0 < csz.toNat → offset.toNat % csz.toNat = 0 ∧
            offset.toNat + csz.toNat ≤ umem_len.toNat) :=
        ⟨hbase.1, hbase.2, fun hp => absurd hp hc0⟩
      rw [ite_eq_right hcsz]
      simp only [decide_eq_true htrue]
  · have hnspan : ¬(
        0 < umem_len.toNat ∧
        (0 : UInt64).toNat ≤ (if csz > 0 && csz < 2048 then csz else 2048).toNat ∧
        offset.toNat + (0 : UInt64).toNat ≤ umem_len.toNat ∧
        (0 < csz.toNat → offset.toNat % csz.toNat + (0 : UInt64).toNat ≤ csz.toNat)) :=
      fun h => hbase ⟨h.1, by omega⟩
    have hnfill : ¬(0 < umem_len.toNat ∧ offset.toNat ≤ umem_len.toNat ∧
        (0 < csz.toNat → offset.toNat % csz.toNat = 0 ∧
          offset.toNat + csz.toNat ≤ umem_len.toNat)) :=
      fun h => hbase ⟨h.1, h.2.1⟩
    simp only [decide_eq_false hnspan, Bool.not_false, ↓reduceIte,
      decide_eq_false hnfill]

end WingProofs.NetAfXdpProps

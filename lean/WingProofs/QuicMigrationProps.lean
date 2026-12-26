-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import Hiss
import WingProofs.Gen.QuicMigration

namespace WingProofs.QuicMigrationProps

open WingProofs.Gen.QuicMigration

theorem new_migration_manager_spec (addr : QuicEndpointAddr) :
    let mgr := new_migration_manager addr
    mgr.active_path.remote_addr = addr ∧
    mgr.active_path.state = PathValidationState.Validated ∧
    mgr.has_probing_path = false := by
  unfold new_migration_manager
  simp [Id.run, pure, Pure.pure]

theorem addr_eq_diff_port_false (a b : QuicEndpointAddr) (hne : a.port ≠ b.port) :
    addr_eq a b = .ok false := by
  unfold addr_eq
  simp [beq_false_of_ne hne, pure, Except.pure]

theorem addr_eq_refl (a : QuicEndpointAddr) (hlen : a.ip.size < 2 ^ 63) :
    addr_eq a a = .ok true := by
  unfold addr_eq
  have hslice : Hiss.slice a.ip 0 (Hiss.len a.ip) = .ok a.ip := by
    unfold Hiss.slice
    have h0i : (0 : Int64).toInt = 0 := rfl
    have hli : (Hiss.len a.ip).toInt = (a.ip.size : Int) := Hiss.int64_len_toInt a.ip hlen
    simp [h0i, hli]
  simp [hslice, Hiss.bind_ok, pure, Except.pure]

theorem path_amplification_limit_exact (rx : UInt64) :
    path_amplification_limit rx = .ok (UInt64.ofNat (min (3 * rx.toNat) (2 ^ 64 - 1))) := by
  unfold path_amplification_limit
  have hdiv : Hiss.div (0xFFFFFFFFFFFFFFFF : UInt64) 3 = .ok 0x5555555555555555 := by decide
  rw [hdiv]
  simp only [Hiss.bind_ok, pure, Except.pure]
  have hrx : rx.toNat < 2 ^ 64 := rx.toBitVec.isLt
  by_cases hgt : rx > 0x5555555555555555
  · simp only [hgt, ite_true]
    have hgt' := UInt64.lt_iff_toNat_lt.mp hgt
    have hc : (0x5555555555555555 : UInt64).toNat = 6148914691236517205 := rfl
    rw [hc] at hgt'
    congr 1; apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change (0xFFFFFFFFFFFFFFFF : UInt64).toNat = (min (3 * rx.toNat) (2 ^ 64 - 1)) % 2 ^ 64
    have hmax : (0xFFFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 64 - 1 := rfl
    rw [hmax, Nat.min_eq_right (by omega)]
  · simp only [hgt, ite_false]
    have hle : rx.toNat ≤ 6148914691236517205 := by
      have hnot := mt UInt64.lt_iff_toNat_lt.mpr hgt
      have hc : (0x5555555555555555 : UInt64).toNat = 6148914691236517205 := rfl
      rw [hc] at hnot; omega
    congr 1; apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change (rx * 3).toNat = (min (3 * rx.toNat) (2 ^ 64 - 1)) % 2 ^ 64
    rw [UInt64.toNat_mul, Nat.min_eq_left (by omega)]
    have h3 : (3 : UInt64).toNat = 3 := rfl
    rw [h3]; omega

theorem can_send_validated_always_true (path : QuicPath) (n : UInt64)
    (hv : path.state = PathValidationState.Validated) :
    can_send__QuicPath__u64 path n = .ok true := by
  unfold can_send__QuicPath__u64
  simp [hv, pure, Except.pure]

theorem can_send_unvalidated_enforces_3x_no_overflow (path : QuicPath) (n : UInt64)
    (hunv : path.state ≠ PathValidationState.Validated) :
    can_send__QuicPath__u64 path n = .ok (decide (path.bytes_sent.toNat + n.toNat ≤ min (3 * path.bytes_received.toNat) (2 ^ 64 - 1))) := by
  unfold can_send__QuicPath__u64
  have hne : (path.state != PathValidationState.Validated) = true := bne_iff_ne.mpr hunv
  have hs : path.bytes_sent.toNat < 2 ^ 64 := path.bytes_sent.toBitVec.isLt
  have hn : n.toNat < 2 ^ 64 := n.toBitVec.isLt
  have hsub : (0xFFFFFFFFFFFFFFFF - path.bytes_sent).toNat = 2 ^ 64 - 1 - path.bytes_sent.toNat := by
    change ((0xFFFFFFFFFFFFFFFF : UInt64).toBitVec - path.bytes_sent.toBitVec).toNat = _
    rw [BitVec.toNat_sub]
    have hm : (0xFFFFFFFFFFFFFFFF : UInt64).toBitVec.toNat = 2 ^ 64 - 1 := rfl
    have hsb : path.bytes_sent.toBitVec.toNat = path.bytes_sent.toNat := rfl
    rw [hm, hsb]; omega
  simp only [hne, Bool.not_true, Bool.false_eq_true, ite_false]
  by_cases hroom : (0xFFFFFFFFFFFFFFFF - path.bytes_sent) ≥ n
  · have hsum_le : path.bytes_sent.toNat + n.toNat ≤ 2 ^ 64 - 1 := by
      have := UInt64.le_iff_toNat_le.mp hroom
      rw [hsub] at this; omega
    simp only [hroom, decide_true, Bool.not_true, Bool.false_eq_true, ite_false,
      path_amplification_limit_exact, Hiss.bind_ok, pure, Except.pure, Except.ok.injEq]
    have hadd : (path.bytes_sent + n).toNat = path.bytes_sent.toNat + n.toNat := by
      rw [UInt64.toNat_add]; omega
    have hlim : (UInt64.ofNat (min (3 * path.bytes_received.toNat) (2 ^ 64 - 1))).toNat =
        min (3 * path.bytes_received.toNat) (2 ^ 64 - 1) := by
      change (min (3 * path.bytes_received.toNat) (2 ^ 64 - 1)) % 2 ^ 64 = _
      have : min (3 * path.bytes_received.toNat) (2 ^ 64 - 1) ≤ 2 ^ 64 - 1 := Nat.min_le_right _ _
      omega
    by_cases hle : path.bytes_sent + n ≤ UInt64.ofNat (min (3 * path.bytes_received.toNat) (2 ^ 64 - 1))
    · have hle' := UInt64.le_iff_toNat_le.mp hle
      rw [hadd, hlim] at hle'
      simp [hle, hle']
    · have hgt' : ¬(path.bytes_sent.toNat + n.toNat ≤ min (3 * path.bytes_received.toNat) (2 ^ 64 - 1)) := by
        intro hc; exact hle (UInt64.le_iff_toNat_le.mpr (by rw [hadd, hlim]; exact hc))
      simp [hle, hgt']
  · have hovf : 2 ^ 64 - 1 < path.bytes_sent.toNat + n.toNat := by
      have hnot := mt UInt64.le_iff_toNat_le.mpr hroom
      rw [hsub] at hnot; omega
    have hgt : ¬(path.bytes_sent.toNat + n.toNat ≤ min (3 * path.bytes_received.toNat) (2 ^ 64 - 1)) := by
      have := Nat.min_le_right (3 * path.bytes_received.toNat) (2 ^ 64 - 1)
      omega
    simp [hroom, hgt, pure, Except.pure]

theorem verify_path_response_token_wrong_len_false (expected received : Array UInt8)
    (hne : received.size ≠ 8) (hlen : received.size < 2 ^ 63) :
    verify_path_response_token expected received = .ok false := by
  unfold verify_path_response_token
  have hneq : (Hiss.len received == 8) = false := by
    apply beq_false_of_ne
    intro heq
    have h1 := congrArg Int64.toInt heq
    rw [Hiss.int64_len_toInt received hlen] at h1
    have h8 : (8 : Int64).toInt = 8 := rfl; rw [h8] at h1; omega
  simp [hneq, pure, Except.pure]

#guard verify_path_response_token #[1, 2, 3, 4, 5, 6, 7, 8] #[1, 2, 3, 4, 5, 6, 7, 8] == .ok true
#guard verify_path_response_token #[1, 2, 3, 4, 5, 6, 7, 8] #[1, 2, 3, 4, 5, 6, 7, 9] == .ok false

end WingProofs.QuicMigrationProps

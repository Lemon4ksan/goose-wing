-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Pure-kernel formal proofs over `WingProofs.Gen.QuicInternal`
-- (translated from goose-wing/quic/internal.goose, RFC 9000 §2.1/§4/§8.1/§19.3 & RFC 9002 §6.1).
import Hiss
import WingProofs.Gen.QuicInternal

namespace WingProofs.QuicInternalProps

open Hiss
open WingProofs.Gen.QuicInternal

private theorem u64_msb_iff (x : UInt64) :
    x.toBitVec.getLsbD 63 = decide (2 ^ 63 ≤ x.toNat) := by
  rw [BitVec.getLsbD_eq_getElem?_getD]
  have hlt : x.toNat < 2 ^ 64 := x.toBitVec.isLt
  simp only [BitVec.getElem?_eq_getElem (by omega : 63 < 64), Option.getD_some,
    BitVec.getElem_eq_testBit_toNat, Nat.testBit, Nat.shiftRight_eq_div_pow]
  have hnat : x.toBitVec.toNat = x.toNat := rfl
  rw [hnat]
  by_cases h : 2 ^ 63 ≤ x.toNat
  · have hd : x.toNat / 2 ^ 63 = 1 := by omega
    simp [h, hd]
  · have hd : x.toNat / 2 ^ 63 = 0 := by omega
    simp [h, hd]

private theorem u64_shr63_and1 (x : UInt64) :
    (Hiss.shr x 63) &&& 1 = if x.toBitVec.getLsbD 63 then 1 else 0 := by
  rw [shr_u64_nat_eq]
  apply UInt64.toNat_inj.mp
  have hlt : x.toNat < 2 ^ 64 := x.toBitVec.isLt
  have hsh : (x >>> (UInt64.ofNat (63 % 64))).toNat = x.toNat / 2 ^ 63 := by
    rw [UInt64.toNat_shiftRight]
    have h63 : (UInt64.ofNat (63 % 64)).toNat % 64 = 63 := by decide
    rw [h63, Nat.shiftRight_eq_div_pow]
  rw [UInt64.toNat_and, hsh, show (1 : UInt64).toNat = 1 by decide, Nat.and_one_is_mod, u64_msb_iff]
  by_cases h : 2 ^ 63 ≤ x.toNat
  · have hd : x.toNat / 2 ^ 63 = 1 := by omega
    simp [h, hd]
  · have hd : x.toNat / 2 ^ 63 = 0 := by omega
    simp [h, hd]

private theorem u64_sub_toNat_cases (a b : UInt64) :
    (a - b).toNat = if b.toNat ≤ a.toNat then a.toNat - b.toNat else a.toNat + 2 ^ 64 - b.toNat := by
  have ha : a.toNat < 2 ^ 64 := a.toBitVec.isLt
  have hb : b.toNat < 2 ^ 64 := b.toBitVec.isLt
  change (a.toBitVec - b.toBitVec).toNat = _
  rw [BitVec.toNat_sub]
  have ha' : a.toBitVec.toNat = a.toNat := rfl
  have hb' : b.toBitVec.toNat = b.toNat := rfl
  rw [ha', hb']
  by_cases h : b.toNat ≤ a.toNat
  · simp only [h, ite_true]
    by_cases hb0 : b.toNat = 0
    · rw [hb0]; omega
    · omega
  · simp only [h, ite_false]
    omega

private theorem ct_lt_u64_spec (a b : UInt64) :
    ct_lt_u64 a b = if a < b then 1 else 0 := by
  unfold ct_lt_u64
  simp only [Id.run, pure, Pure.pure]
  rw [u64_shr63_and1]
  have hget : (((~~~a) &&& b) ||| (((~~~a) ^^^ b) &&& (a - b))).toBitVec.getLsbD 63 =
      ((!(a.toBitVec.getLsbD 63) && b.toBitVec.getLsbD 63) ||
       ((xor (!(a.toBitVec.getLsbD 63)) (b.toBitVec.getLsbD 63)) && (a - b).toBitVec.getLsbD 63)) := by
    simp [UInt64.toBitVec_or, UInt64.toBitVec_and, UInt64.toBitVec_xor, UInt64.toBitVec_not]
  rw [hget, u64_msb_iff a, u64_msb_iff b, u64_msb_iff (a - b)]
  have ha : a.toNat < 2 ^ 64 := a.toBitVec.isLt
  have hb : b.toNat < 2 ^ 64 := b.toBitVec.isLt
  have hsub := u64_sub_toNat_cases a b
  simp only [UInt64.lt_iff_toNat_lt]
  by_cases h1 : 2 ^ 63 ≤ a.toNat <;> by_cases h2 : 2 ^ 63 ≤ b.toNat <;> by_cases hab : a.toNat < b.toNat
  · have hns : ¬ (b.toNat ≤ a.toNat) := by omega
    rw [hsub]; simp only [hns, ite_false]
    have hge : 2 ^ 63 ≤ a.toNat + 2 ^ 64 - b.toNat := by omega
    simp [h1, h2, hab, hge]
  · have hs : b.toNat ≤ a.toNat := by omega
    rw [hsub]; simp only [hs, ite_true]
    have hlt : ¬ (2 ^ 63 ≤ a.toNat - b.toNat) := by omega
    simp [h1, h2, hab, hlt]
  · omega
  · simp [h1, h2, hab]
  · simp [h1, h2, hab]
  · omega
  · have hns : ¬ (b.toNat ≤ a.toNat) := by omega
    rw [hsub]; simp only [hns, ite_false]
    have hge : 2 ^ 63 ≤ a.toNat + 2 ^ 64 - b.toNat := by omega
    simp [h1, h2, hab, hge]
  · have hs : b.toNat ≤ a.toNat := by omega
    rw [hsub]; simp only [hs, ite_true]
    have hlt : ¬ (2 ^ 63 ≤ a.toNat - b.toNat) := by omega
    simp [h1, h2, hab, hlt]

private theorem sub_sat_u64_toNat (a b : UInt64) :
    (sub_sat_u64 a b).toNat = a.toNat - b.toNat := by
  unfold sub_sat_u64 sat_mask_u64
  simp only [ct_lt_u64_spec, Id.run, pure, Pure.pure]
  by_cases h : a < b
  · simp only [h, ite_true]
    have hmask : ~~~(0 - ((1 : UInt64) &&& 1)) = 0 := by decide
    rw [hmask]
    have hand : ((a - b) &&& 0) = 0 := by
      apply UInt64.eq_of_toBitVec_eq; exact BitVec.and_zero
    rw [hand, UInt64.toNat_zero]
    have hlt := UInt64.lt_iff_toNat_lt.mp h; omega
  · simp only [h, ite_false]
    have hmask : ~~~(0 - ((0 : UInt64) &&& 1)) = 0xFFFFFFFFFFFFFFFF := by decide
    rw [hmask]
    have hand : ((a - b) &&& 0xFFFFFFFFFFFFFFFF) = a - b := by
      apply UInt64.eq_of_toBitVec_eq
      change (a - b).toBitVec &&& BitVec.allOnes 64 = (a - b).toBitVec
      exact BitVec.and_allOnes
    rw [hand, u64_sub_toNat_cases]
    have hge : b.toNat ≤ a.toNat := Classical.byContradiction fun hlt =>
      h (UInt64.lt_iff_toNat_lt.mpr (by omega))
    simp only [hge, ite_true]

/-- RFC 9000 §19.3.1: every valid descending ACK range step produces a non-empty interval
strictly separated by at least `gap + 2` packets below `prev_smallest`. -/
theorem step_descending_ack_range_spec (prev_smallest gap ack_range : UInt64)
    (iv : AckInterval) (hok : step_descending_ack_range prev_smallest gap ack_range = (iv, true)) :
    iv.smallest.toNat ≤ iv.largest.toNat ∧
    iv.largest.toNat + gap.toNat + 2 = prev_smallest.toNat ∧
    iv.smallest.toNat + ack_range.toNat = iv.largest.toNat := by
  unfold step_descending_ack_range at hok
  simp only [Id.run, pure, Pure.pure] at hok
  by_cases h1 : !((prev_smallest >= 2) && ((sub_sat_u64 prev_smallest 2) >= gap))
  · simp [h1] at hok
  · simp only [h1] at hok
    have hp2 : 2 ≤ prev_smallest.toNat := by
      cases hc : decide (prev_smallest ≥ 2)
      · simp [hc] at h1
      · exact UInt64.le_iff_toNat_le.mp (of_decide_eq_true hc)
    have hgap : gap.toNat ≤ prev_smallest.toNat - 2 := by
      cases hc : decide (sub_sat_u64 prev_smallest 2 ≥ gap)
      · simp [hc] at h1
      · have := UInt64.le_iff_toNat_le.mp (of_decide_eq_true hc)
        rw [sub_sat_u64_toNat] at this
        have h2 : (2 : UInt64).toNat = 2 := rfl; omega
    by_cases h2 : !(sub_sat_u64 (sub_sat_u64 prev_smallest 2) gap >= ack_range)
    · simp [h2] at hok
    · simp only [h2] at hok
      have har : ack_range.toNat ≤ (sub_sat_u64 (sub_sat_u64 prev_smallest 2) gap).toNat := by
        cases hc : decide (sub_sat_u64 (sub_sat_u64 prev_smallest 2) gap ≥ ack_range)
        · simp [hc] at h2
        · exact UInt64.le_iff_toNat_le.mp (of_decide_eq_true hc)
      rcases hok with ⟨rfl, _⟩
      simp only [sub_sat_u64_toNat] at har ⊢
      have h2n : (2 : UInt64).toNat = 2 := rfl
      omega

theorem rtt_abs_diff_symm (a b : UInt64) :
    rtt_abs_diff a b = rtt_abs_diff b a := by
  unfold rtt_abs_diff Hiss.max Hiss.min
  apply UInt64.toNat_inj.mp
  simp only [Id.run, pure, Pure.pure, sub_sat_u64_toNat]
  by_cases h1 : a < b
  · have hlt := UInt64.lt_iff_toNat_lt.mp h1
    have h2 : ¬ (b < a) := fun h => by have := UInt64.lt_iff_toNat_lt.mp h; omega
    simp only [h1, h2, ite_true, ite_false]
  · have hge : b.toNat ≤ a.toNat := by
      have := mt UInt64.lt_iff_toNat_lt.mpr h1; omega
    by_cases h2 : b < a
    · simp only [h1, h2, ite_true, ite_false]
    · have heq : a.toNat = b.toNat := by
        have := mt UInt64.lt_iff_toNat_lt.mpr h2; omega
      simp only [h1, h2, ite_false, heq]

theorem rtt_abs_diff_self (a : UInt64) :
    rtt_abs_diff a a = 0 := by
  unfold rtt_abs_diff Hiss.max Hiss.min
  apply UInt64.toNat_inj.mp
  simp [Id.run, pure, Pure.pure, sub_sat_u64_toNat]

theorem calc_space_loss_delay_ge_granularity (rtt : RttState) :
    QUIC_TIMER_GRANULARITY_US ≤ calc_space_loss_delay rtt := by
  unfold calc_space_loss_delay
  simp only [Id.run, pure, Pure.pure]
  let scaled := Hiss.shr (mul_sat_u64 (Hiss.max rtt.latest_rtt_us rtt.smoothed_rtt_us) QUIC_LOSS_TIME_NUMERATOR) 3
  change QUIC_TIMER_GRANULARITY_US ≤ Hiss.max scaled QUIC_TIMER_GRANULARITY_US
  unfold Hiss.max
  by_cases h : scaled < QUIC_TIMER_GRANULARITY_US
  · simp only [h, ite_true]; exact UInt64.le_refl _
  · simp only [h, ite_false]
    rw [UInt64.le_iff_toNat_le]
    have hnl := mt UInt64.lt_iff_toNat_lt.mpr h
    omega

theorem is_sent_packet_lost_future_pn_false (pkt : SentPacketMeta) (largest_acked lost_time : UInt64)
    (hgt : pkt.pn > largest_acked) :
    is_sent_packet_lost pkt largest_acked lost_time = false := by
  unfold is_sent_packet_lost
  have hnotle : ¬(pkt.pn ≤ largest_acked) := fun h => by
    have := UInt64.le_iff_toNat_le.mp h
    have := UInt64.lt_iff_toNat_lt.mp hgt; omega
  simp [Id.run, pure, Pure.pure, hnotle]

/-- RFC 9000 §8.1: anti-amplification limit equals exact `min (3 * rx) (2^64 - 1)` without overflow or abort. -/
theorem path_amplification_limit_exact (rx : UInt64) :
    ∃ lim, path_amplification_limit rx = .ok lim ∧
      lim.toNat = Nat.min (rx.toNat * 3) (2 ^ 64 - 1) := by
  unfold path_amplification_limit
  have hd := Hiss.div_of_ne_zero_uint (0xFFFFFFFFFFFFFFFF : UInt64) 3 rfl (by decide)
  rw [hd]; simp only [bind_ok]
  have hq : (GooseInt.ofIntWrap (Int.tdiv (GooseInt.toInt (0xFFFFFFFFFFFFFFFF : UInt64)) (GooseInt.toInt (3 : UInt64))) : UInt64) =
      6148914691236517205 := by decide
  rw [hq]
  by_cases h : rx > 6148914691236517205
  · simp only [h, ite_true]
    refine ⟨0xFFFFFFFFFFFFFFFF, rfl, ?_⟩
    have hgt := UInt64.lt_iff_toNat_lt.mp h
    have hq_n : (6148914691236517205 : UInt64).toNat = 6148914691236517205 := rfl
    have hff : (0xFFFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 64 - 1 := by decide
    rw [hff]; unfold Nat.min; rw [Nat.min_def]; split <;> omega
  · simp only [h, ite_false]
    refine ⟨rx * 3, rfl, ?_⟩
    have hle : rx.toNat ≤ 6148914691236517205 := by
      have := mt UInt64.lt_iff_toNat_lt.mpr h
      change ¬(6148914691236517205 < rx.toNat) at this; omega
    have hmul : (rx * 3).toNat = (rx.toNat * 3) % 2 ^ 64 := UInt64.toNat_mul rx 3
    rw [hmul]; unfold Nat.min; rw [Nat.min_def]; split <;> omega

theorem calc_unspent_credit_spec (limit consumed : UInt64) :
    (calc_unspent_credit limit consumed).toNat = limit.toNat - consumed.toNat := by
  unfold calc_unspent_credit
  simp only [Id.run, pure, Pure.pure]
  by_cases h : limit > consumed
  · have hlt := UInt64.lt_iff_toNat_lt.mp h
    simp only [h, decide_true, Bool.not_true, Bool.false_eq_true, ite_false, u64_sub_toNat_cases]
    have hle : consumed.toNat ≤ limit.toNat := by omega
    simp only [hle, ite_true]
  · have hle : limit.toNat ≤ consumed.toNat := by
      have := mt UInt64.lt_iff_toNat_lt.mpr h; omega
    simp only [h, decide_false, Bool.not_false, ite_true]
    change 0 = limit.toNat - consumed.toNat
    omega

theorem calc_advertised_window_candidate_bounded (base win : UInt64) :
    calc_advertised_window_candidate base win ≤ QUIC_VARINT_MAX := by
  unfold calc_advertised_window_candidate
  simp only [Id.run, pure, Pure.pure]
  cases h : ((base + win) < base) || ((base + win) > QUIC_VARINT_MAX)
  · simp only [Bool.false_eq_true, ite_false]
    rw [UInt64.le_iff_toNat_le]
    have hng : ¬((base + win) > QUIC_VARINT_MAX) := fun hg => by
      simp [hg] at h
    have hnl : ¬(QUIC_VARINT_MAX.toNat < (base + win).toNat) :=
      fun hl => hng (UInt64.lt_iff_toNat_lt.mpr hl)
    omega
  · simp only [ite_true]; exact UInt64.le_refl _

theorem calc_safe_accumulate_bytes_monotone_no_wrap (cur delta : UInt64) :
    cur ≤ calc_safe_accumulate_bytes cur delta := by
  unfold calc_safe_accumulate_bytes
  simp only [Id.run, pure, Pure.pure]
  by_cases h : cur + delta < cur
  · simp only [h, ite_true]; exact UInt64.le_refl _
  · simp only [h, ite_false]
    rw [UInt64.le_iff_toNat_le]
    have hnl : ¬((cur + delta).toNat < cur.toNat) := fun hl => h (UInt64.lt_iff_toNat_lt.mpr hl)
    omega

theorem is_within_limit_iff (offset len limit : UInt64) :
    is_within_limit offset len limit = true ↔ offset.toNat + len.toNat ≤ limit.toNat := by
  unfold is_within_limit
  simp only [Id.run, pure, Pure.pure]
  by_cases h : offset > limit
  · have hgt := UInt64.lt_iff_toNat_lt.mp h
    simp only [h, ite_true, Bool.false_eq_true, false_iff]
    omega
  · have hle : offset.toNat ≤ limit.toNat := by
      have := mt UInt64.lt_iff_toNat_lt.mpr h; omega
    simp only [h, ite_false, decide_eq_true_eq, ge_iff_le, UInt64.le_iff_toNat_le,
      u64_sub_toNat_cases, hle, ite_true]
    omega

theorem validate_recv_final_size_immutable (est new_f bytes_recv consumed : UInt64) :
    validate_recv_final_size true est new_f bytes_recv consumed = (est == new_f) := by
  unfold validate_recv_final_size
  simp [Id.run, pure, Pure.pure]

theorem is_peer_initiated_stream_duality (sid : UInt64) :
    is_peer_initiated_stream sid QuicRole.Client = !(is_peer_initiated_stream sid QuicRole.Server) := by
  unfold is_peer_initiated_stream
  simp only [Id.run, pure, Pure.pure, beq_self_eq_true, ite_true]
  have hbit : (sid &&& 1).toNat < 2 := by
    rw [UInt64.toNat_and, show (1 : UInt64).toNat = 1 by decide]
    have := Nat.and_le_right (n := sid.toNat) (m := 1); omega
  have hcases : (sid &&& 1) = 0 ∨ (sid &&& 1) = 1 := by
    have hval : (sid &&& 1) = UInt64.ofNat (sid &&& 1).toNat := UInt64.ofNat_toNat.symm
    rw [hval]
    match h : (sid &&& 1).toNat, hbit with
    | 0, _ => left; rfl
    | 1, _ => right; rfl
  rcases hcases with h | h <;> simp [h]

end WingProofs.QuicInternalProps

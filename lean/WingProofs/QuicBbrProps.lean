-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Pure-kernel formal proofs over `WingProofs.Gen.QuicBbr`
-- (translated from goose-wing/quic/bbr.goose, draft-ietf-ccwg-bbr & RFC 9438 CUBIC).
import Hiss
import WingProofs.Gen.QuicBbr

namespace WingProofs.QuicBbrProps

open Hiss
open WingProofs.Gen.QuicBbr

theorem new_pacer_rate_positive (init : UInt64) :
    (new_pacer init).pacing_rate_bps > 0 := by
  unfold new_pacer
  simp only [Id.run, pure, Pure.pure]
  split
  · assumption
  · decide

theorem new_pacer_default_10mbps :
    (new_pacer 0).pacing_rate_bps = 10000000 := by
  decide

theorem bbr_bdp_fallback_when_no_rtt (bw : UInt64) :
    bbr_bdp bw 0 = .ok 12000 ∧ bbr_bdp bw 0xFFFFFFFFFFFFFFFF = .ok 12000 := by
  unfold bbr_bdp
  constructor
  · have h : !(((0 : UInt64) > 0) && ((0 : UInt64) != 0xFFFFFFFFFFFFFFFF)) = true := by decide
    simp only []; rfl
  · have h : !(((0xFFFFFFFFFFFFFFFF : UInt64) > 0) && ((0xFFFFFFFFFFFFFFFF : UInt64) != 0xFFFFFFFFFFFFFFFF)) = true := by decide
    simp only []; rfl

theorem bbr_bdp_never_errors_and_bounded (bw min_rtt : UInt64) :
    ∃ bdp, bbr_bdp bw min_rtt = .ok bdp ∧ bdp.toNat ≤ 18446744073709 := by
  unfold bbr_bdp
  by_cases h : !((min_rtt > 0) && (min_rtt != 0xFFFFFFFFFFFFFFFF))
  · simp only [h, ite_true]
    exact ⟨10 * 1200, rfl, by decide⟩
  · simp only [h]
    have hdiv := Hiss.div_of_ne_zero_uint (mul_sat_u64 (Hiss.shr bw 3) min_rtt) 1000000 rfl (by decide)
    rw [hdiv]
    refine ⟨_, rfl, ?_⟩
    let m := mul_sat_u64 (Hiss.shr bw 3) min_rtt
    have hmlt : m.toNat < 2 ^ 64 := m.toBitVec.isLt
    change (UInt64.ofBitVec (BitVec.ofInt 64 (Int.tdiv (m.toNat : Int) (1000000 : Int)))).toNat ≤ 18446744073709
    rw [UInt64.toNat_ofBitVec, BitVec.toNat_ofInt]
    have htdiv : Int.tdiv (m.toNat : Int) (1000000 : Int) = ((m.toNat / 1000000 : Nat) : Int) := by
      rw [Int.tdiv_eq_ediv_of_nonneg (Int.natCast_nonneg _)]; rfl
    rw [htdiv]
    change (((m.toNat / 1000000 : Nat) : Int) % (2 ^ 64 : Int)).toNat ≤ 18446744073709
    rw [Int.emod_eq_of_lt (by omega) (by omega)]
    omega

theorem can_send_never_errors_and_rate_floor (p : Pacer) (now_us pkt_bytes : UInt64) :
    ∃ delay allowed p', can_send p now_us pkt_bytes = .ok (delay, allowed, p') ∧
      64000 ≤ p'.pacing_rate_bps.toNat ∧
      (allowed = true → delay = 0) := by
  unfold can_send
  let rate := Hiss.max p.pacing_rate_bps 64000
  have hrate_ge : 64000 ≤ rate.toNat := by
    dsimp only [rate]; unfold Hiss.max
    by_cases h : p.pacing_rate_bps < 64000
    · simp only [h, ite_true]; decide
    · simp only [h, ite_false]
      have hnl := mt UInt64.lt_iff_toNat_lt.mpr h
      change ¬(p.pacing_rate_bps.toNat < 64000) at hnl
      omega
  have hrate_nz : GooseInt.toInt rate ≠ 0 := by
    change (rate.toNat : Int) ≠ 0; omega
  have hdiv := Hiss.div_of_ne_zero_uint (mul_sat_u64 pkt_bytes 8000000) rate rfl hrate_nz
  change ∃ delay allowed p', (do
    let mut pacer := p
    pacer := { pacer with pacing_rate_bps := rate }
    let dur_u64 := Hiss.min (← Hiss.div (mul_sat_u64 pkt_bytes 8000000) rate) 1000000000
    let dur_us := (Hiss.cast dur_u64 : Int64)
    if pacer.last_pacing_time_us == 0 then
      pacer := { pacer with last_pacing_time_us := now_us }
      pacer := { pacer with bucket_balance_us := -dur_us }
      return (0, true, pacer)
    let mut elapsed : Int64 := 0
    if now_us > pacer.last_pacing_time_us then
      elapsed := (Hiss.cast (Hiss.min (now_us - pacer.last_pacing_time_us) 1000000000) : Int64)
      pacer := { pacer with last_pacing_time_us := now_us }
    pacer := { pacer with bucket_balance_us := Hiss.min (add_sat_i64 pacer.bucket_balance_us elapsed) pacer.burst_allowance_us }
    if pacer.bucket_balance_us >= 0 then
      pacer := { pacer with bucket_balance_us := sub_sat_i64 pacer.bucket_balance_us dur_us }
      return (0, true, pacer)
    let delay_us := (Hiss.cast (-pacer.bucket_balance_us) : UInt64)
    return (delay_us, false, pacer)) = .ok (delay, allowed, p') ∧
    64000 ≤ p'.pacing_rate_bps.toNat ∧ (allowed = true → delay = 0)
  rw [hdiv]; simp only [bind_ok]
  cases h0 : (p.last_pacing_time_us == 0)
  · simp only [Bool.false_eq_true, ite_false]
    by_cases hgt : now_us > p.last_pacing_time_us
    · simp only [hgt, ite_true, pure, Except.pure]
      by_cases hbal : Hiss.min (add_sat_i64 p.bucket_balance_us
          (Hiss.cast (Hiss.min (now_us - p.last_pacing_time_us) 1000000000) : Int64))
          p.burst_allowance_us ≥ 0
      · simp only [hbal, ite_true]
        refine ⟨0, true, _, rfl, ?_, fun _ => rfl⟩; exact hrate_ge
      · simp only [hbal, ite_false]
        refine ⟨_, false, _, rfl, ?_, fun hc => Bool.noConfusion hc⟩; exact hrate_ge
    · simp only [hgt, ite_false, pure, Except.pure]
      by_cases hbal : Hiss.min (add_sat_i64 p.bucket_balance_us 0) p.burst_allowance_us ≥ 0
      · simp only [hbal, ite_true]
        refine ⟨0, true, _, rfl, ?_, fun _ => rfl⟩; exact hrate_ge
      · simp only [hbal, ite_false]
        refine ⟨_, false, _, rfl, ?_, fun hc => Bool.noConfusion hc⟩; exact hrate_ge
  · simp only [ite_true, pure, Except.pure]
    refine ⟨0, true, _, rfl, ?_, fun _ => rfl⟩
    exact hrate_ge

theorem on_congestion_signal_never_errors (bbr : BbrState)
    (inflight loss acked ce pkts : UInt64) :
    ∃ bbr', on_congestion_signal bbr inflight loss acked ce pkts = .ok bbr' := by
  unfold on_congestion_signal BBR_BETA_DENOM
  have hd16 : ∀ x : UInt64, ∃ q, Hiss.div x 16 = .ok q := fun x =>
    ⟨_, Hiss.div_of_ne_zero_uint x 16 rfl (by decide)⟩
  have hd2 : ∀ x : UInt64, ∃ q, Hiss.div x 2 = .ok q := fun x =>
    ⟨_, Hiss.div_of_ne_zero_uint x 2 rfl (by decide)⟩
  have hd1024 : ∀ x : UInt64, ∃ q, Hiss.div x 1024 = .ok q := fun x =>
    ⟨_, Hiss.div_of_ne_zero_uint x 1024 rfl (by decide)⟩
  have hd100 : ∀ x : UInt64, ∃ q, Hiss.div x 100 = .ok q := fun x =>
    ⟨_, Hiss.div_of_ne_zero_uint x 100 rfl (by decide)⟩
  by_cases hloss : mul_sat_u64 loss 100 > mul_sat_u64 acked 2
  · simp only [hloss, ite_true]
    cases hecn : ((pkts > 0) && (ce > 0))
    · simp only [Bool.false_eq_true, ite_false]
      rcases hd100 _ with ⟨q4, hq4⟩; rw [hq4]; dsimp only [bind, Except.bind]
      rcases hd100 _ with ⟨q5, hq5⟩; rw [hq5]; dsimp only [bind, Except.bind, pure, Except.pure]
      cases hm : ((bbr.mode == BbrMode.ProbeBwCruise) || (bbr.mode == BbrMode.ProbeBwUp))
      · simp only [Bool.false_eq_true, ite_false]; exact ⟨_, rfl⟩
      · simp only [ite_true]; exact ⟨_, rfl⟩
    · have hpkts_pos : pkts > 0 := by
        simp only [Bool.and_eq_true, decide_eq_true_eq] at hecn; exact hecn.1
      have hpkts_nz : GooseInt.toInt pkts ≠ 0 := by
        change (pkts.toNat : Int) ≠ 0
        have := UInt64.lt_iff_toNat_lt.mp hpkts_pos
        have h0 : (0 : UInt64).toNat = 0 := rfl; omega
      have hdf := Hiss.div_of_ne_zero_uint (mul_sat_u64 (Hiss.min ce pkts) 1024) pkts rfl hpkts_nz
      simp only [ite_true]
      rw [hdf]; dsimp only [bind, Except.bind]
      rcases hd16 _ with ⟨q1, hq1⟩; rw [hq1]; dsimp only [bind, Except.bind]
      rcases hd2 _ with ⟨q2, hq2⟩; rw [hq2]; dsimp only [bind, Except.bind]
      rcases hd1024 _ with ⟨q3, hq3⟩; rw [hq3]; dsimp only [bind, Except.bind]
      rcases hd100 _ with ⟨q4, hq4⟩; rw [hq4]; dsimp only [bind, Except.bind]
      rcases hd100 _ with ⟨q5, hq5⟩; rw [hq5]; dsimp only [bind, Except.bind, pure, Except.pure]
      cases hm : ((bbr.mode == BbrMode.ProbeBwCruise) || (bbr.mode == BbrMode.ProbeBwUp))
      · simp only [Bool.false_eq_true, ite_false]; exact ⟨_, rfl⟩
      · simp only [ite_true]; exact ⟨_, rfl⟩
  · simp only [hloss, ite_false]
    cases hecn : ((pkts > 0) && (ce > 0))
    · simp only [Bool.false_eq_true, ite_false]
      exact ⟨_, rfl⟩
    · have hpkts_pos : pkts > 0 := by
        simp only [Bool.and_eq_true, decide_eq_true_eq] at hecn; exact hecn.1
      have hpkts_nz : GooseInt.toInt pkts ≠ 0 := by
        change (pkts.toNat : Int) ≠ 0
        have := UInt64.lt_iff_toNat_lt.mp hpkts_pos
        have h0 : (0 : UInt64).toNat = 0 := rfl; omega
      have hdf := Hiss.div_of_ne_zero_uint (mul_sat_u64 (Hiss.min ce pkts) 1024) pkts rfl hpkts_nz
      simp only [ite_true]
      rw [hdf]; dsimp only [bind, Except.bind]
      rcases hd16 _ with ⟨q1, hq1⟩; rw [hq1]; dsimp only [bind, Except.bind]
      rcases hd2 _ with ⟨q2, hq2⟩; rw [hq2]; dsimp only [bind, Except.bind]
      rcases hd1024 _ with ⟨q3, hq3⟩; rw [hq3]; dsimp only [bind, Except.bind]
      exact ⟨_, rfl⟩

theorem on_congestion_signal_loss_floors_and_down (bbr : BbrState)
    (inflight loss acked : UInt64)
    (hloss : mul_sat_u64 loss 100 > mul_sat_u64 acked 2)
    (hmode : bbr.mode = BbrMode.ProbeBwCruise ∨ bbr.mode = BbrMode.ProbeBwUp) :
    ∃ bbr', on_congestion_signal bbr inflight loss acked 0 0 = .ok bbr' ∧
      BBR_MIN_CWND_BYTES ≤ bbr'.inflight_hi_bytes ∧
      bbr'.mode = BbrMode.ProbeBwDown := by
  unfold on_congestion_signal BBR_BETA_DENOM
  have hecn : (((0 : UInt64) > 0) && ((0 : UInt64) > 0)) = false := by decide
  simp only [hloss, ite_true, hecn, Bool.false_eq_true, ite_false]
  have hd1 := Hiss.div_of_ne_zero_uint (mul_sat_u64 inflight BBR_BETA_NUM) 100 rfl (by decide)
  have hd2 := Hiss.div_of_ne_zero_uint (mul_sat_u64 bbr.bw_hi_bps BBR_BETA_NUM) 100 rfl (by decide)
  rw [hd1]; dsimp only [bind, Except.bind]
  rw [hd2]; dsimp only [bind, Except.bind]
  have hmode_b : ((bbr.mode == BbrMode.ProbeBwCruise) || (bbr.mode == BbrMode.ProbeBwUp)) = true := by
    rcases hmode with h | h <;> simp [h]
  simp only [hmode_b, ite_true]
  refine ⟨_, rfl, ?_, rfl⟩
  let scaled : UInt64 := GooseInt.ofIntWrap (Int.tdiv (GooseInt.toInt (mul_sat_u64 inflight BBR_BETA_NUM)) (GooseInt.toInt (100 : UInt64)))
  change BBR_MIN_CWND_BYTES ≤ Hiss.max scaled BBR_MIN_CWND_BYTES
  unfold Hiss.max
  by_cases hlt : scaled < BBR_MIN_CWND_BYTES
  · simp only [hlt, ite_true]; exact UInt64.le_refl _
  · simp only [hlt, ite_false]
    rw [UInt64.le_iff_toNat_le]
    have hnl := mt UInt64.lt_iff_toNat_lt.mpr hlt; omega

theorem check_startup_full_bandwidth_noop_when_not_startup (bbr : BbrState) (round_done : Bool)
    (h : round_done = false ∨ bbr.mode ≠ BbrMode.Startup ∨ bbr.full_bw_reached = true ∨ bbr.bw_hi_bps = 0) :
    check_startup_full_bandwidth bbr round_done = .ok bbr := by
  unfold check_startup_full_bandwidth
  have hf : (((round_done && (bbr.mode == BbrMode.Startup)) && (!bbr.full_bw_reached)) &&
      (bbr.bw_hi_bps > 0)) = false := by
    rcases h with h1 | hne | h3 | h4
    · simp [h1]
    · simp [beq_false_of_ne hne]
    · simp [h3]
    · simp [h4]
  simp only [hf, Bool.not_false, ite_true]; rfl

theorem check_startup_full_bandwidth_never_errors (bbr : BbrState) (round_done : Bool) :
    ∃ bbr', check_startup_full_bandwidth bbr round_done = .ok bbr' := by
  unfold check_startup_full_bandwidth
  by_cases h : !(((round_done && (bbr.mode == BbrMode.Startup)) && (!bbr.full_bw_reached)) && (bbr.bw_hi_bps > 0))
  · simp only [h, ite_true]; exact ⟨bbr, rfl⟩
  · simp only [h]
    have hd := Hiss.div_of_ne_zero_uint (mul_sat_u64 bbr.full_bw_bps 5) 4 rfl (by decide)
    rw [hd]; simp only [bind_ok, pure, Except.pure]
    cases hbw : ((bbr.bw_hi_bps >= (GooseInt.ofIntWrap (Int.tdiv (GooseInt.toInt (mul_sat_u64 bbr.full_bw_bps 5)) (GooseInt.toInt (4 : UInt64))) : UInt64)) && (bbr.bw_hi_bps > 0))
    · simp only [Bool.false_eq_true, ite_false]
      by_cases h3 : add_sat_u32 bbr.full_bw_count 1 ≥ 3
      · simp only [h3, ite_true]; exact ⟨_, rfl⟩
      · simp only [h3, ite_false]; exact ⟨_, rfl⟩
    · simp only [ite_true]; exact ⟨_, rfl⟩

theorem on_loss_ignores_prior_epoch_packet (cubic : CubicState) (now_us pkt_sent_us : UInt64)
    (hrec : cubic.recovery_start_us > 0)
    (hpos : pkt_sent_us > 0)
    (hprior : pkt_sent_us ≤ cubic.recovery_start_us) :
    on_loss cubic now_us pkt_sent_us = .ok cubic := by
  unfold on_loss
  simp only [hrec, hpos, hprior, decide_true, ite_true, Bool.not_true, Bool.not_false]
  rfl

theorem on_loss_ignores_prior_timestamp_when_no_pkt_time (cubic : CubicState) (now_us : UInt64)
    (hrec : cubic.recovery_start_us > 0)
    (hprior : now_us ≤ cubic.recovery_start_us) :
    on_loss cubic now_us 0 = .ok cubic := by
  unfold on_loss
  have h0 : ¬((0 : UInt64) > 0) := by decide
  simp only [hrec, h0, hprior, decide_true, ite_true, ite_false, Bool.not_true, Bool.not_false]
  rfl

end WingProofs.QuicBbrProps

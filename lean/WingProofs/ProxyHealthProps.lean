-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import Hiss
import WingProofs.Gen.ProxyHealth

namespace WingProofs.ProxyHealthProps

open WingProofs.Gen.ProxyHealth

private theorem u32_msb_iff (x : UInt32) :
    x.toBitVec.getLsbD 31 = decide (2 ^ 31 ≤ x.toNat) := by
  rw [BitVec.getLsbD_eq_getElem?_getD]
  have hlt : x.toNat < 2 ^ 32 := x.toBitVec.isLt
  simp only [BitVec.getElem?_eq_getElem (by omega : 31 < 32), Option.getD_some,
    BitVec.getElem_eq_testBit_toNat, Nat.testBit, Nat.shiftRight_eq_div_pow]
  have hnat : x.toBitVec.toNat = x.toNat := rfl
  rw [hnat]
  by_cases h : 2 ^ 31 ≤ x.toNat
  · have hd : x.toNat / 2 ^ 31 = 1 := by omega
    simp [h, hd]
  · have hd : x.toNat / 2 ^ 31 = 0 := by omega
    simp [h, hd]

private theorem u32_shr31_and1 (x : UInt32) :
    (Hiss.shr x 31) &&& 1 = if x.toBitVec.getLsbD 31 then 1 else 0 := by
  rw [Hiss.shr_u32_nat_eq]
  apply UInt32.toNat_inj.mp
  have hlt : x.toNat < 2 ^ 32 := x.toBitVec.isLt
  have hsh : (x >>> (UInt32.ofNat (31 % 32))).toNat = x.toNat / 2 ^ 31 := by
    rw [UInt32.toNat_shiftRight]
    have h31 : (UInt32.ofNat (31 % 32)).toNat % 32 = 31 := by decide
    rw [h31, Nat.shiftRight_eq_div_pow]
  rw [UInt32.toNat_and, hsh, show (1 : UInt32).toNat = 1 by decide, Nat.and_one_is_mod, u32_msb_iff]
  by_cases h : 2 ^ 31 ≤ x.toNat
  · have hd : x.toNat / 2 ^ 31 = 1 := by omega
    simp [h, hd]
  · have hd : x.toNat / 2 ^ 31 = 0 := by omega
    simp [h, hd]

private theorem u32_sub_toNat_cases (a b : UInt32) :
    (a - b).toNat = if b.toNat ≤ a.toNat then a.toNat - b.toNat else a.toNat + 2 ^ 32 - b.toNat := by
  have ha : a.toNat < 2 ^ 32 := a.toBitVec.isLt
  have hb : b.toNat < 2 ^ 32 := b.toBitVec.isLt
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

private theorem ct_lt_u32_spec (a b : UInt32) :
    ct_lt_u32 a b = if a < b then 1 else 0 := by
  unfold ct_lt_u32
  simp only [Id.run, pure, Pure.pure]
  rw [u32_shr31_and1]
  have hget : (((~~~a) &&& b) ||| (((~~~a) ^^^ b) &&& (a - b))).toBitVec.getLsbD 31 =
      ((!(a.toBitVec.getLsbD 31) && b.toBitVec.getLsbD 31) ||
       ((xor (!(a.toBitVec.getLsbD 31)) (b.toBitVec.getLsbD 31)) && (a - b).toBitVec.getLsbD 31)) := by
    simp [UInt32.toBitVec_or, UInt32.toBitVec_and, UInt32.toBitVec_xor, UInt32.toBitVec_not]
  rw [hget, u32_msb_iff a, u32_msb_iff b, u32_msb_iff (a - b)]
  have ha : a.toNat < 2 ^ 32 := a.toBitVec.isLt
  have hb : b.toNat < 2 ^ 32 := b.toBitVec.isLt
  have hsub := u32_sub_toNat_cases a b
  simp only [UInt32.lt_iff_toNat_lt]
  by_cases h1 : 2 ^ 31 ≤ a.toNat <;> by_cases h2 : 2 ^ 31 ≤ b.toNat <;> by_cases hab : a.toNat < b.toNat
  · have hns : ¬ (b.toNat ≤ a.toNat) := by omega
    rw [hsub]; simp only [hns, ite_false]
    have hge : 2 ^ 31 ≤ a.toNat + 2 ^ 32 - b.toNat := by omega
    simp [h1, h2, hab, hge]
  · have hs : b.toNat ≤ a.toNat := by omega
    rw [hsub]; simp only [hs, ite_true]
    have hlt : ¬ (2 ^ 31 ≤ a.toNat - b.toNat) := by omega
    simp [h1, h2, hab, hlt]
  · omega
  · simp [h1, h2, hab]
  · simp [h1, h2, hab]
  · omega
  · have hns : ¬ (b.toNat ≤ a.toNat) := by omega
    rw [hsub]; simp only [hns, ite_false]
    have hge : 2 ^ 31 ≤ a.toNat + 2 ^ 32 - b.toNat := by omega
    simp [h1, h2, hab, hge]
  · have hs : b.toNat ≤ a.toNat := by omega
    rw [hsub]; simp only [hs, ite_true]
    have hlt : ¬ (2 ^ 31 ≤ a.toNat - b.toNat) := by omega
    simp [h1, h2, hab, hlt]

private theorem sat_mask_u32_zero : sat_mask_u32 0 = 0 := by decide
private theorem sat_mask_u32_one : sat_mask_u32 1 = 0xFFFFFFFF := by decide

theorem add_sat_u32_spec (a b : UInt32) :
    (add_sat_u32 a b).toNat = min (a.toNat + b.toNat) (2 ^ 32 - 1) := by
  unfold add_sat_u32
  simp only [Id.run, pure, Pure.pure, ct_lt_u32_spec]
  have ha : a.toNat < 2 ^ 32 := a.toBitVec.isLt
  have hb : b.toNat < 2 ^ 32 := b.toBitVec.isLt
  have hadd : (a + b).toNat = (a.toNat + b.toNat) % 2 ^ 32 := UInt32.toNat_add a b
  by_cases hovf : a + b < a
  · have hlt : (a + b).toNat < a.toNat := UInt32.lt_iff_toNat_lt.mp hovf
    simp only [hovf, ite_true, sat_mask_u32_one]
    have hor : (a + b) ||| (0xFFFFFFFF : UInt32) = 0xFFFFFFFF := by
      apply UInt32.eq_of_toBitVec_eq
      rw [UInt32.toBitVec_or]
      exact BitVec.or_allOnes
    rw [hor]
    change 4294967295 = min (a.toNat + b.toNat) (2 ^ 32 - 1)
    rw [Nat.min_def]; split <;> omega
  · have hge : a.toNat ≤ (a + b).toNat := by
      have := mt UInt32.lt_iff_toNat_lt.mpr hovf; omega
    simp only [hovf, ite_false, sat_mask_u32_zero]
    have hor : (a + b) ||| (0 : UInt32) = a + b := by
      apply UInt32.eq_of_toBitVec_eq
      rw [UInt32.toBitVec_or]
      exact BitVec.or_zero
    rw [hor]
    rw [Nat.min_def]; split <;> omega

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
  rw [Hiss.shr_u64_nat_eq]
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

private theorem sat_mask_u64_zero : sat_mask_u64 0 = 0 := by decide
private theorem sat_mask_u64_one : sat_mask_u64 1 = 0xFFFFFFFFFFFFFFFF := by decide

theorem add_sat_u64_spec (a b : UInt64) :
    (add_sat_u64 a b).toNat = min (a.toNat + b.toNat) (2 ^ 64 - 1) := by
  unfold add_sat_u64
  simp only [Id.run, pure, Pure.pure, ct_lt_u64_spec]
  have ha : a.toNat < 2 ^ 64 := a.toBitVec.isLt
  have hb : b.toNat < 2 ^ 64 := b.toBitVec.isLt
  have hadd : (a + b).toNat = (a.toNat + b.toNat) % 2 ^ 64 := UInt64.toNat_add a b
  by_cases hovf : a + b < a
  · have hlt : (a + b).toNat < a.toNat := UInt64.lt_iff_toNat_lt.mp hovf
    simp only [hovf, ite_true, sat_mask_u64_one]
    have hor : (a + b) ||| (0xFFFFFFFFFFFFFFFF : UInt64) = 0xFFFFFFFFFFFFFFFF := by
      apply UInt64.eq_of_toBitVec_eq
      rw [UInt64.toBitVec_or]
      exact BitVec.or_allOnes
    rw [hor]
    change 18446744073709551615 = min (a.toNat + b.toNat) (2 ^ 64 - 1)
    rw [Nat.min_def]; split <;> omega
  · have hge : a.toNat ≤ (a + b).toNat := by
      have := mt UInt64.lt_iff_toNat_lt.mpr hovf; omega
    simp only [hovf, ite_false, sat_mask_u64_zero]
    have hor : (a + b) ||| (0 : UInt64) = a + b := by
      apply UInt64.eq_of_toBitVec_eq
      rw [UInt64.toBitVec_or]
      exact BitVec.or_zero
    rw [hor]
    rw [Nat.min_def]; split <;> omega

theorem new_health_check_config_positive
    (interval_ms timeout_ms : UInt64) (healthy_thresh unhealthy_thresh : UInt32) :
    let cfg := new_health_check_config interval_ms timeout_ms healthy_thresh unhealthy_thresh
    cfg.interval_ms > 0 ∧
    cfg.timeout_ms > 0 ∧
    cfg.healthy_threshold > 0 ∧
    cfg.unhealthy_threshold > 0 ∧
    cfg.expected_status = 200 := by
  unfold new_health_check_config
  simp only [Id.run, pure, Pure.pure]
  refine ⟨?_, ?_, ?_, ?_, trivial⟩
  · split
    · assumption
    · decide
  · split
    · assumption
    · decide
  · split
    · assumption
    · decide
  · split
    · assumption
    · decide

theorem new_health_check_config_defaults :
    let cfg := new_health_check_config 0 0 0 0
    cfg.interval_ms = 5000 ∧
    cfg.timeout_ms = 2000 ∧
    cfg.healthy_threshold = 2 ∧
    cfg.unhealthy_threshold = 3 ∧
    cfg.expected_status = 200 := by
  decide

theorem record_probe_failure_resets_successes (h : UpstreamHealth) (cfg : HealthCheckConfig) :
    (record_probe_failure h cfg).2.consecutive_successes = 0 := by
  unfold record_probe_failure
  simp only [Id.run, pure, Pure.pure]
  split <;> rfl

theorem record_probe_failure_return_eq_state (h : UpstreamHealth) (cfg : HealthCheckConfig) :
    (record_probe_failure h cfg).1 = (record_probe_failure h cfg).2.state := by
  unfold record_probe_failure
  simp only [Id.run, pure, Pure.pure]
  split <;> rfl

theorem record_probe_failure_saturates_counters (h : UpstreamHealth) (cfg : HealthCheckConfig) :
    let h' := (record_probe_failure h cfg).2
    h'.consecutive_failures.toNat = min (h.consecutive_failures.toNat + 1) (2 ^ 32 - 1) ∧
    h'.total_probes.toNat = min (h.total_probes.toNat + 1) (2 ^ 64 - 1) ∧
    h'.failed_probes.toNat = min (h.failed_probes.toNat + 1) (2 ^ 64 - 1) := by
  unfold record_probe_failure
  simp only [Id.run, pure, Pure.pure]
  split <;> exact ⟨add_sat_u32_spec _ _, add_sat_u64_spec _ _, add_sat_u64_spec _ _⟩

theorem record_probe_failure_probing_becomes_down (h : UpstreamHealth) (cfg : HealthCheckConfig)
    (hp : h.state = HealthState.Probing) :
    (record_probe_failure h cfg).1 = HealthState.Down := by
  unfold record_probe_failure
  simp only [Id.run, pure, Pure.pure, hp, beq_self_eq_true, Bool.or_true, ite_true]

theorem record_probe_failure_threshold_becomes_down (h : UpstreamHealth) (cfg : HealthCheckConfig)
    (ht : cfg.unhealthy_threshold.toNat ≤ min (h.consecutive_failures.toNat + 1) (2 ^ 32 - 1)) :
    (record_probe_failure h cfg).1 = HealthState.Down := by
  unfold record_probe_failure
  simp only [Id.run, pure, Pure.pure]
  have hge : add_sat_u32 h.consecutive_failures 1 ≥ cfg.unhealthy_threshold := by
    rw [ge_iff_le, UInt32.le_iff_toNat_le, add_sat_u32_spec]
    exact ht
  simp only [hge, decide_true, Bool.true_or, ite_true]

theorem record_probe_failure_down_absorbing (h : UpstreamHealth) (cfg : HealthCheckConfig)
    (hd : h.state = HealthState.Down) :
    (record_probe_failure h cfg).1 = HealthState.Down := by
  unfold record_probe_failure
  simp only [Id.run, pure, Pure.pure, hd]
  split <;> rfl

theorem record_probe_failure_up_below_threshold_stays_up (h : UpstreamHealth) (cfg : HealthCheckConfig)
    (hu : h.state = HealthState.Up)
    (hlt : h.consecutive_failures.toNat + 1 < cfg.unhealthy_threshold.toNat) :
    (record_probe_failure h cfg).1 = HealthState.Up := by
  unfold record_probe_failure
  simp only [Id.run, pure, Pure.pure, hu]
  have hnotge : ¬(add_sat_u32 h.consecutive_failures 1 ≥ cfg.unhealthy_threshold) := by
    rw [ge_iff_le, UInt32.le_iff_toNat_le, add_sat_u32_spec, Nat.min_def]
    have h1 : (1 : UInt32).toNat = 1 := rfl
    rw [h1]
    split <;> omega
  have hne : (HealthState.Up == HealthState.Probing) = false := rfl
  simp only [hnotge, decide_false, hne, Bool.false_or, Bool.false_eq_true, ite_false]

theorem enter_probing_state_from_down (h : UpstreamHealth) (hd : h.state = HealthState.Down) :
    let r := enter_probing_state h
    r.1 = true ∧ r.2.state = HealthState.Probing ∧ r.2.consecutive_successes = 0 := by
  unfold enter_probing_state
  simp only [Id.run, pure, Pure.pure, hd, beq_self_eq_true, Bool.not_true]
  exact ⟨rfl, rfl, rfl⟩

theorem enter_probing_state_non_down_noop (h : UpstreamHealth) (hnd : h.state ≠ HealthState.Down) :
    enter_probing_state h = (false, h) := by
  unfold enter_probing_state
  simp only [Id.run, pure, Pure.pure]
  have hbeq : (h.state == HealthState.Down) = false := beq_false_of_ne hnd
  simp only [hbeq, Bool.not_false, ite_true]

end WingProofs.ProxyHealthProps

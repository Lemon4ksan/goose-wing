-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Pure-kernel formal proofs over `WingProofs.Gen.QuicDplpmtud`
-- (translated from goose-wing/quic/dplpmtud.goose, RFC 8899).
import WingProofs.Gen.QuicDplpmtud

namespace WingProofs.QuicDplpmtudProps

open Hiss
open WingProofs.Gen.QuicDplpmtud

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

private theorem add_sat_u64_toNat (a b : UInt64) :
    (add_sat_u64 a b).toNat = Nat.min (a.toNat + b.toNat) (2 ^ 64 - 1) := by
  unfold add_sat_u64 sat_mask_u64
  simp only [ct_lt_u64_spec, Id.run, pure, Pure.pure]
  have ha : a.toNat < 2 ^ 64 := a.toBitVec.isLt
  have hb : b.toNat < 2 ^ 64 := b.toBitVec.isLt
  have hadd : (a + b).toNat = (a.toNat + b.toNat) % 2 ^ 64 := UInt64.toNat_add a b
  by_cases h : (a + b) < a
  · simp only [h, ite_true]
    have hmask : (0 - ((1 : UInt64) &&& 1)) = 0xFFFFFFFFFFFFFFFF := by decide
    rw [hmask]
    have hor : ((a + b) ||| 0xFFFFFFFFFFFFFFFF) = 0xFFFFFFFFFFFFFFFF := by
      apply UInt64.eq_of_toBitVec_eq
      change (a + b).toBitVec ||| BitVec.allOnes 64 = BitVec.allOnes 64
      exact BitVec.or_allOnes
    rw [hor, show (0xFFFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 64 - 1 by decide]
    have hlt := UInt64.lt_iff_toNat_lt.mp h
    rw [hadd] at hlt
    unfold Nat.min; rw [Nat.min_def]
    split <;> omega
  · simp only [h, ite_false]
    have hmask : (0 - ((0 : UInt64) &&& 1)) = 0 := by decide
    rw [hmask]
    have hor : ((a + b) ||| 0) = a + b := by
      apply UInt64.eq_of_toBitVec_eq
      exact BitVec.or_zero
    rw [hor, hadd]
    have hge : ¬ ((a + b).toNat < a.toNat) := fun hl => h (UInt64.lt_iff_toNat_lt.mpr hl)
    rw [hadd] at hge
    unfold Nat.min; rw [Nat.min_def]
    split <;> omega

private theorem add_sat_u64_ge_left (a b : UInt64) : a ≤ add_sat_u64 a b := by
  rw [UInt64.le_iff_toNat_le, add_sat_u64_toNat]
  unfold Nat.min; rw [Nat.min_def]
  have ha : a.toNat < 2 ^ 64 := a.toBitVec.isLt
  split <;> omega

#guard calc_dplpmtud_probe_payload_size 1500 49 == 1451
#guard calc_dplpmtud_probe_payload_size 1500 69 == 1431
#guard calc_dplpmtud_probe_payload_size 40 49 == 0
#guard get_candidate_pmtu 0 == 1200
#guard get_candidate_pmtu 1 == 1280
#guard get_candidate_pmtu 2 == 1420
#guard get_candidate_pmtu 3 == 1500

theorem calc_dplpmtud_probe_payload_size_spec (target_mtu overhead : UInt32) :
    (calc_dplpmtud_probe_payload_size target_mtu overhead).toNat =
      target_mtu.toNat - overhead.toNat := by
  unfold calc_dplpmtud_probe_payload_size
  simp only [Id.run, pure, Pure.pure]
  by_cases h : overhead < target_mtu
  · have hgt : target_mtu > overhead := h
    simp only [hgt, ite_true]
    have hlt := UInt32.lt_iff_toNat_lt.mp h
    change (target_mtu.toBitVec - overhead.toBitVec).toNat = _
    rw [BitVec.toNat_sub]
    have hm : target_mtu.toNat < 2 ^ 32 := target_mtu.toBitVec.isLt
    have ho : overhead.toNat < 2 ^ 32 := overhead.toBitVec.isLt
    have hm' : target_mtu.toBitVec.toNat = target_mtu.toNat := rfl
    have ho' : overhead.toBitVec.toNat = overhead.toNat := rfl
    rw [hm', ho']
    by_cases ho0 : overhead.toNat = 0
    · rw [ho0]; omega
    · omega
  · have hng : ¬ (target_mtu > overhead) := h
    simp only [hng, ite_false, UInt32.toNat_zero]
    have hle : target_mtu.toNat ≤ overhead.toNat := Classical.byContradiction fun hlt =>
      h (UInt32.lt_iff_toNat_lt.mpr (by omega))
    omega

theorem get_candidate_pmtu_bounds (idx : UInt32) :
    PMTU_BASE ≤ get_candidate_pmtu idx ∧ get_candidate_pmtu idx ≤ PMTU_ETHERNET := by
  unfold get_candidate_pmtu PMTU_BASE PMTU_IPV6_MIN PMTU_INTERMEDIATE PMTU_ETHERNET
  simp only [Id.run, pure, Pure.pure]
  split
  · decide
  · split
    · decide
    · split
      · decide
      · decide

theorem get_candidate_pmtu_strictly_increasing :
    get_candidate_pmtu 0 < get_candidate_pmtu 1 ∧
    get_candidate_pmtu 1 < get_candidate_pmtu 2 ∧
    get_candidate_pmtu 2 < get_candidate_pmtu 3 := by
  decide

theorem on_probe_acked_mismatch_noop (d : Dplpmtud) (acked_size : UInt32) (now_ms : UInt64)
    (h : acked_size ≠ d.probed_size) :
    on_probe_acked__Dplpmtud__u32__u64 d acked_size now_ms = (false, d) := by
  unfold on_probe_acked__Dplpmtud__u32__u64
  simp [h]

theorem on_probe_acked_current_pmtu_monotone (d : Dplpmtud) (acked_size : UInt32) (now_ms : UInt64) :
    d.current_pmtu ≤ (on_probe_acked__Dplpmtud__u32__u64 d acked_size now_ms).2.current_pmtu := by
  unfold on_probe_acked__Dplpmtud__u32__u64 Hiss.max
  simp only [Id.run, pure, Pure.pure]
  split
  · exact UInt32.le_refl _
  · split
    · split
      · exact UInt32.le_of_lt ‹_›
      · exact UInt32.le_refl _
    · split
      · split
        · split
          · exact UInt32.le_of_lt ‹_›
          · exact UInt32.le_refl _
        · split
          · exact UInt32.le_of_lt ‹_›
          · exact UInt32.le_refl _
      · split
        · exact UInt32.le_of_lt ‹_›
        · exact UInt32.le_refl _

theorem on_probe_acked_resets_probe_count (d : Dplpmtud) (now_ms : UInt64) :
    (on_probe_acked__Dplpmtud__u32__u64 d d.probed_size now_ms).1 = true ∧
    (on_probe_acked__Dplpmtud__u32__u64 d d.probed_size now_ms).2.probe_count = 0 := by
  unfold on_probe_acked__Dplpmtud__u32__u64
  simp only [beq_self_eq_true, Bool.not_true, Bool.false_eq_true, ite_false, Id.run, pure, Pure.pure]
  split
  · exact ⟨rfl, rfl⟩
  · split
    · split <;> exact ⟨rfl, rfl⟩
    · exact ⟨rfl, rfl⟩

theorem on_probe_acked_base_to_search (d : Dplpmtud) (now_ms : UInt64)
    (hs : d.state = DplpmtudState.Base) :
    let (_, d') := on_probe_acked__Dplpmtud__u32__u64 d d.probed_size now_ms
    d'.state = DplpmtudState.Search ∧ d'.probe_idx = 1 ∧ d'.probed_size = PMTU_IPV6_MIN := by
  unfold on_probe_acked__Dplpmtud__u32__u64
  simp [hs, get_candidate_pmtu]

theorem on_probe_acked_search_completes (d : Dplpmtud) (now_ms : UInt64)
    (hs : d.state = DplpmtudState.Search) (hidx : d.probe_idx = 3) :
    let (ok, d') := on_probe_acked__Dplpmtud__u32__u64 d d.probed_size now_ms
    ok = true ∧ d'.state = DplpmtudState.SearchComplete ∧ now_ms ≤ d'.search_timer_ms := by
  unfold on_probe_acked__Dplpmtud__u32__u64 CANDIDATE_PMTU_COUNT
  simp only [hs, hidx, beq_self_eq_true, Bool.not_true, Bool.false_eq_true, ite_false, ite_true,
    Id.run, pure, Pure.pure]
  have h4 : ¬ ((3 : UInt32) + 1 < 4) := by decide
  simp only [h4, ite_false]
  exact ⟨rfl, rfl, add_sat_u64_ge_left now_ms d.pmtu_raise_timer_ms⟩

theorem on_probe_lost_unrelated_noop (d : Dplpmtud) (lost_size : UInt32) (now_ms : UInt64)
    (h1 : lost_size ≠ d.probed_size)
    (h2 : d.state ≠ DplpmtudState.SearchComplete ∨ lost_size ≠ d.current_pmtu) :
    on_probe_lost__Dplpmtud__u32__u64 d lost_size now_ms = (false, d) := by
  unfold on_probe_lost__Dplpmtud__u32__u64
  have hcond : ((lost_size == d.probed_size) ||
      ((d.state == DplpmtudState.SearchComplete) && (lost_size == d.current_pmtu))) = false := by
    cases h2 with
    | inl hst => simp [h1, hst]
    | inr hsz => simp [h1, hsz]
  simp [hcond]

theorem on_probe_lost_base_to_error (d : Dplpmtud) (now_ms : UInt64)
    (hs : d.state = DplpmtudState.Base) (hc : d.probe_count + 1 ≥ d.max_probes) :
    let (cont, d') := on_probe_lost__Dplpmtud__u32__u64 d d.probed_size now_ms
    cont = false ∧ d'.state = DplpmtudState.Error ∧ d'.probe_count = 0 := by
  unfold on_probe_lost__Dplpmtud__u32__u64
  simp [hs, hc]

theorem on_probe_lost_search_to_complete (d : Dplpmtud) (now_ms : UInt64)
    (hs : d.state = DplpmtudState.Search) (hc : d.probe_count + 1 ≥ d.max_probes) :
    let (cont, d') := on_probe_lost__Dplpmtud__u32__u64 d d.probed_size now_ms
    cont = false ∧ d'.state = DplpmtudState.SearchComplete ∧
    d'.probed_size = d.current_pmtu ∧ d'.probe_count = 0 ∧ now_ms ≤ d'.search_timer_ms := by
  unfold on_probe_lost__Dplpmtud__u32__u64
  simp only [hs, hc, beq_self_eq_true, Bool.true_or, Bool.not_true, Bool.false_eq_true,
    ite_false, ite_true, Id.run, pure, Pure.pure]
  exact ⟨rfl, rfl, rfl, rfl, add_sat_u64_ge_left now_ms d.pmtu_raise_timer_ms⟩

theorem on_probe_lost_blackhole_resets_to_base (d : Dplpmtud) (now_ms : UInt64)
    (hs : d.state = DplpmtudState.SearchComplete) (hc : d.probe_count + 1 ≥ d.max_probes) :
    let (cont, d') := on_probe_lost__Dplpmtud__u32__u64 d d.current_pmtu now_ms
    cont = false ∧ d'.state = DplpmtudState.Base ∧
    d'.current_pmtu = PMTU_BASE ∧ d'.probed_size = PMTU_BASE ∧
    d'.probe_idx = 0 ∧ d'.probe_count = 0 := by
  unfold on_probe_lost__Dplpmtud__u32__u64
  simp [hs, hc]

theorem on_search_timer_non_complete_noop (d : Dplpmtud) (now_ms : UInt64)
    (hs : d.state ≠ DplpmtudState.SearchComplete) :
    on_search_timer d now_ms = d := by
  unfold on_search_timer
  simp [hs]

theorem on_search_timer_before_expiry_noop (d : Dplpmtud) (now_ms : UInt64)
    (hlt : now_ms < d.search_timer_ms) :
    on_search_timer d now_ms = d := by
  unfold on_search_timer
  have hge : ¬ (now_ms ≥ d.search_timer_ms) := by
    intro h; exact Nat.not_lt.mpr (UInt64.le_iff_toNat_le.mp h) (UInt64.lt_iff_toNat_lt.mp hlt)
  simp [hge]

theorem on_search_timer_restarts_search (d : Dplpmtud) (now_ms : UInt64)
    (hs : d.state = DplpmtudState.SearchComplete)
    (hexp : now_ms ≥ d.search_timer_ms)
    (hpmtu : d.current_pmtu < d.max_pmtu) :
    let d' := on_search_timer d now_ms
    d'.state = DplpmtudState.Search ∧ d'.probe_count = 0 ∧
    PMTU_BASE ≤ d'.probed_size ∧ d'.probed_size ≤ PMTU_ETHERNET ∧
    now_ms ≤ d'.search_timer_ms := by
  unfold on_search_timer
  simp only [hs, hexp, hpmtu, beq_self_eq_true, decide_true, Bool.not_true,
    Bool.false_eq_true, ite_false, ite_true, Id.run, pure, Pure.pure]
  split
  · exact ⟨rfl, rfl, (get_candidate_pmtu_bounds 3).1, (get_candidate_pmtu_bounds 3).2,
      add_sat_u64_ge_left now_ms d.pmtu_raise_timer_ms⟩
  · split
    · exact ⟨rfl, rfl, (get_candidate_pmtu_bounds 2).1, (get_candidate_pmtu_bounds 2).2,
        add_sat_u64_ge_left now_ms d.pmtu_raise_timer_ms⟩
    · exact ⟨rfl, rfl, (get_candidate_pmtu_bounds 1).1, (get_candidate_pmtu_bounds 1).2,
        add_sat_u64_ge_left now_ms d.pmtu_raise_timer_ms⟩

end WingProofs.QuicDplpmtudProps

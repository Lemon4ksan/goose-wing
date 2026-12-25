-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.QuicFlow` (translated from goose-wing/quic/flow_control.goose).
-- Covers RFC 9000 §4.1/§4.2/§19.9 connection flow-control monotonicity, credit conservation, and window updates.
import WingProofs.Gen.QuicFlow

namespace WingProofs.QuicFlowProps

open Hiss
open WingProofs.Gen.QuicFlow

-- ---- Concrete RFC 9000 §4 ground-truth checks ----

#guard (new_flow_control 0xFFFFFFFFFFFFFFFF 0xFFFFFFFFFFFFFFFF).max_data_remote == QUIC_VARINT_MAX
#guard (new_flow_control 0xFFFFFFFFFFFFFFFF 0xFFFFFFFFFFFFFFFF).max_data_local == QUIC_VARINT_MAX
#guard remaining_conn_credit (new_flow_control 1024 65536) == 1024
#guard calc_unspent_credit 100 40 == 60
#guard calc_unspent_credit 40 100 == 0
#guard calc_window_renewal_threshold 0 == 0
#guard calc_window_renewal_threshold 1 == 1
#guard calc_window_renewal_threshold 65536 == 32768
#guard calc_advertised_window_candidate QUIC_VARINT_MAX 10 == QUIC_VARINT_MAX
#guard calc_advertised_window_candidate 0xFFFFFFFFFFFFFFFF 1 == QUIC_VARINT_MAX
#guard (update_remote_max_data (new_flow_control 1000 65536) 2000).1 == true
#guard (update_remote_max_data (new_flow_control 1000 65536) 1000).1 == false
#guard (update_remote_max_data (new_flow_control 1000 65536) 500).1 == false
#guard (update_remote_max_data (new_flow_control 1000 65536) (QUIC_VARINT_MAX + 1)).1 == false
#guard (check_conn_window_update { new_flow_control 0 100 with bytes_read_total := 51 }).1 == 151
#guard (check_conn_window_update { new_flow_control 0 100 with bytes_read_total := 50 }).2.1 == false

-- ---- Initialization ----

theorem new_flow_control_bounds (r w : UInt64) :
    let fc := new_flow_control r w
    fc.max_data_remote ≤ QUIC_VARINT_MAX ∧
    fc.max_data_local ≤ QUIC_VARINT_MAX ∧
    fc.local_window_size ≤ QUIC_VARINT_MAX ∧
    fc.last_advertised_max_data = fc.max_data_local ∧
    fc.bytes_sent_total = 0 ∧
    fc.is_data_blocked = false := by
  dsimp only [new_flow_control, Hiss.min, QUIC_VARINT_MAX, Id.run, pure, Pure.pure]
  refine ⟨?_, ?_, ?_, rfl, rfl, rfl⟩
  · by_cases h : (0x3FFFFFFFFFFFFFFF : UInt64) < r <;> simp only [h, ↓reduceIte]
    · exact UInt64.le_refl _
    · exact UInt64.not_lt.mp h
  · by_cases hw : (0x3FFFFFFFFFFFFFFF : UInt64) < w <;> simp only [hw, ↓reduceIte]
    · exact UInt64.le_refl _
    · exact UInt64.not_lt.mp hw
  · by_cases hw : (0x3FFFFFFFFFFFFFFF : UInt64) < w <;> simp only [hw, ↓reduceIte]
    · exact UInt64.le_refl _
    · exact UInt64.not_lt.mp hw

theorem new_flow_control_initial_credit (r w : UInt64) :
    remaining_conn_credit (new_flow_control r w) = Hiss.min r QUIC_VARINT_MAX := by
  simp only [remaining_conn_credit, calc_unspent_credit, new_flow_control, Hiss.min,
             QUIC_VARINT_MAX, Id.run, pure, Pure.pure]
  by_cases h : (0x3FFFFFFFFFFFFFFF : UInt64) < r
  · simp [h]
  · simp only [h, ↓reduceIte]
    by_cases hr : (0 : UInt64) < r
    · simp [hr]
    · have hz : r = 0 := by
        apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
        change r.toNat = (0 : UInt64).toNat
        have hne : ¬ ((0 : UInt64).toNat < r.toNat) := fun hh => hr (UInt64.lt_iff_toNat_lt.mpr hh)
        have h0 : (0 : UInt64).toNat = 0 := by decide
        omega
      simp [hr, hz]

-- ---- Credit conservation (RFC 9000 §4.1) ----

theorem calc_unspent_credit_conservation (limit consumed : UInt64)
    (h : consumed ≤ limit) :
    calc_unspent_credit limit consumed + consumed = limit := by
  simp only [calc_unspent_credit, Id.run, pure, Pure.pure]
  by_cases hlt : consumed < limit
  · simp only [show decide (limit > consumed) = true from decide_eq_true hlt,
               Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    have hle := UInt64.le_iff_toNat_le.mp h
    change ((limit - consumed).toNat + consumed.toNat) % 2 ^ 64 = limit.toNat
    rw [UInt64.toNat_sub_of_le _ _ h]
    have hl : limit.toNat < 2 ^ 64 := limit.toBitVec.isLt
    rw [show limit.toNat - consumed.toNat + consumed.toNat = limit.toNat by omega, Nat.mod_eq_of_lt hl]
  · have heq : limit = consumed := by
      apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
      change limit.toNat = consumed.toNat
      have h1 := UInt64.le_iff_toNat_le.mp h
      have h2 := UInt64.le_iff_toNat_le.mp (UInt64.not_lt.mp hlt)
      omega
    have hng : ¬ (limit > consumed) := hlt
    simp [hng, heq]

theorem calc_unspent_credit_zero_of_ge (limit consumed : UInt64)
    (h : limit ≤ consumed) :
    calc_unspent_credit limit consumed = 0 := by
  have hng : ¬ (limit > consumed) := UInt64.not_lt.mpr h
  simp [calc_unspent_credit, hng, Id.run, pure, Pure.pure]

theorem calc_unspent_credit_le_limit (limit consumed : UInt64) :
    calc_unspent_credit limit consumed ≤ limit := by
  simp only [calc_unspent_credit, Id.run, pure, Pure.pure]
  by_cases hgt : consumed < limit
  · simp only [show decide (limit > consumed) = true from decide_eq_true hgt,
               Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    apply UInt64.le_iff_toNat_le.mpr
    rw [UInt64.toNat_sub_of_le _ _ (UInt64.le_of_lt hgt)]
    omega
  · have hng : ¬ (limit > consumed) := hgt
    simp only [hng, decide_false, Bool.not_false, ↓reduceIte]
    exact UInt64.le_iff_toNat_le.mpr (by
      have h0 : (0 : UInt64).toNat = 0 := by decide
      omega)

theorem remaining_conn_credit_conservation (fc : QuicFlowControl)
    (h : fc.bytes_sent_total ≤ fc.max_data_remote) :
    remaining_conn_credit fc + fc.bytes_sent_total = fc.max_data_remote :=
  calc_unspent_credit_conservation fc.max_data_remote fc.bytes_sent_total h

theorem remaining_conn_credit_zero_of_exhausted (fc : QuicFlowControl)
    (h : fc.max_data_remote ≤ fc.bytes_sent_total) :
    remaining_conn_credit fc = 0 :=
  calc_unspent_credit_zero_of_ge fc.max_data_remote fc.bytes_sent_total h

theorem remaining_conn_credit_le_remote (fc : QuicFlowControl) :
    remaining_conn_credit fc ≤ fc.max_data_remote :=
  calc_unspent_credit_le_limit fc.max_data_remote fc.bytes_sent_total

-- ---- Monotonic remote MAX_DATA updates (RFC 9000 §4.2, §19.9) ----

theorem update_remote_max_data_ok_iff (fc : QuicFlowControl) (new_limit : UInt64) :
    (update_remote_max_data fc new_limit).1 = true ↔
      (new_limit ≤ QUIC_VARINT_MAX ∧ fc.max_data_remote < new_limit) := by
  simp only [update_remote_max_data, Id.run, pure, Pure.pure]
  by_cases h : (new_limit <= QUIC_VARINT_MAX && new_limit > fc.max_data_remote) = true
  · simp only [h, Bool.not_true, Bool.false_eq_true, ↓reduceIte, true_iff]
    simp only [Bool.and_eq_true, decide_eq_true_eq] at h
    exact h
  · simp only [h, Bool.not_false, ↓reduceIte, Bool.false_eq_true, false_iff]
    simp only [Bool.and_eq_true, decide_eq_true_eq] at h
    exact h

theorem update_remote_max_data_monotone (fc : QuicFlowControl) (new_limit : UInt64) :
    fc.max_data_remote ≤ (update_remote_max_data fc new_limit).2.max_data_remote := by
  simp only [update_remote_max_data, Id.run, pure, Pure.pure]
  split
  · exact UInt64.le_refl _
  · rename_i h
    simp only [Bool.not_eq_true', Bool.and_eq_false_iff, decide_eq_false_iff_not, not_or,
               Decidable.not_not] at h
    exact UInt64.le_of_lt h.2

theorem update_remote_max_data_preserves_bound (fc : QuicFlowControl) (new_limit : UInt64)
    (h : fc.max_data_remote ≤ QUIC_VARINT_MAX) :
    (update_remote_max_data fc new_limit).2.max_data_remote ≤ QUIC_VARINT_MAX := by
  simp only [update_remote_max_data, Id.run, pure, Pure.pure]
  split
  · exact h
  · rename_i hok
    simp only [Bool.not_eq_true', Bool.and_eq_false_iff, decide_eq_false_iff_not, not_or,
               Decidable.not_not] at hok
    exact hok.1

theorem update_remote_max_data_ok_spec (fc : QuicFlowControl) (new_limit : UInt64)
    (hok : (update_remote_max_data fc new_limit).1 = true) :
    let fc' := (update_remote_max_data fc new_limit).2
    fc'.max_data_remote = new_limit ∧
    fc'.is_data_blocked = false ∧
    fc.max_data_remote < fc'.max_data_remote ∧
    fc'.max_data_remote ≤ QUIC_VARINT_MAX := by
  have hcond := (update_remote_max_data_ok_iff fc new_limit).mp hok
  have hle : new_limit ≤ QUIC_VARINT_MAX := hcond.1
  have hgt : fc.max_data_remote < new_limit := hcond.2
  simp [update_remote_max_data, hle, hgt, Id.run, pure, Pure.pure]

theorem update_remote_max_data_reject_unchanged (fc : QuicFlowControl) (new_limit : UInt64)
    (hrej : (update_remote_max_data fc new_limit).1 = false) :
    (update_remote_max_data fc new_limit).2 = fc := by
  by_cases hc : (new_limit <= QUIC_VARINT_MAX && new_limit > fc.max_data_remote) = true
  · simp [update_remote_max_data, hc, Id.run, pure, Pure.pure] at hrej
  · simp [update_remote_max_data, hc, Id.run, pure, Pure.pure]

-- ---- Window renewal threshold & candidate (RFC 9000 §4.2) ----

theorem calc_window_renewal_threshold_zero :
    calc_window_renewal_threshold 0 = 0 := by
  decide

theorem calc_window_renewal_threshold_bounds (w : UInt64) (hw : 0 < w) :
    1 ≤ calc_window_renewal_threshold w ∧ calc_window_renewal_threshold w ≤ w := by
  have hw_pos : 0 < w.toNat := UInt64.lt_iff_toNat_lt.mp hw
  have hne : (w == 0) = false := beq_false_of_ne (fun h => by subst h; exact absurd hw_pos (by decide))
  simp only [calc_window_renewal_threshold, Hiss.max, shr_u64_nat_eq, hne,
             Bool.false_eq_true, ↓reduceIte, Id.run, pure, Pure.pure]
  have hc1 : UInt64.ofNat (1 % 64) = 1 := by decide
  rw [hc1]
  have hsh : (w >>> (1 : UInt64)).toNat = w.toNat / 2 := by
    rw [UInt64.toNat_shiftRight, show (1 : UInt64).toNat % 64 = 1 from rfl,
      Nat.shiftRight_eq_div_pow]
  split
  · rename_i hlt
    have hlt_n : (1 : UInt64).toNat < (w >>> (1 : UInt64)).toNat := UInt64.lt_iff_toNat_lt.mp hlt
    exact ⟨UInt64.le_iff_toNat_le.mpr (by omega),
           UInt64.le_iff_toNat_le.mpr (by rw [hsh]; omega)⟩
  · exact ⟨UInt64.le_refl _,
           UInt64.le_iff_toNat_le.mpr (by change 1 ≤ w.toNat; omega)⟩

theorem calc_window_renewal_threshold_half (w : UInt64) (hw : 2 ≤ w) :
    (calc_window_renewal_threshold w).toNat = w.toNat / 2 := by
  have hne : (w == 0) = false := by
    apply beq_false_of_ne; intro h; subst h; exact absurd hw (by decide)
  simp only [calc_window_renewal_threshold, Hiss.max, hne,
             Bool.false_eq_true, ↓reduceIte, Id.run, pure, Pure.pure]
  have hsh : (Hiss.shr w 1).toNat = w.toNat / 2 := by
    unfold Hiss.shr
    simp only [goose_int_toInt_u64, shift_count_nat]
    change (BitVec.ofInt 64 (Int.fdiv (w.toNat : Int) ((2 ^ ((1 : Int).emod (64 : Int)).toNat : Nat) : Int))).toNat = w.toNat / 2
    rw [show ((1 : Int).emod (64 : Int)).toNat = 1 by decide,
        show (2 ^ 1 : Nat) = 2 by rfl,
        Int.fdiv_eq_ediv_of_nonneg (w.toNat : Int) (Int.natCast_nonneg 2),
        ← Int.natCast_ediv, BitVec.ofInt_natCast, BitVec.toNat_ofNat]
    exact Nat.mod_eq_of_lt (Nat.lt_of_le_of_lt (Nat.div_le_self _ _) w.toBitVec.isLt)
  have hw2 := UInt64.le_iff_toNat_le.mp hw
  have h2_n : (2 : UInt64).toNat = 2 := by decide
  have h1_n : (1 : UInt64).toNat = 1 := by decide
  split
  · exact hsh
  · rename_i hnl
    have hle : ¬ ((1 : UInt64).toNat < (Hiss.shr w 1).toNat) := fun hh => hnl (UInt64.lt_iff_toNat_lt.mpr hh)
    rw [hsh, h1_n] at hle
    rw [h1_n]
    omega

theorem calc_advertised_window_candidate_le_max (base w : UInt64) :
    calc_advertised_window_candidate base w ≤ QUIC_VARINT_MAX := by
  simp only [calc_advertised_window_candidate, QUIC_VARINT_MAX, Id.run, pure, Pure.pure]
  split
  · exact UInt64.le_refl _
  · rename_i h
    simp only [Bool.or_eq_true, not_or] at h
    exact UInt64.not_lt.mp (fun hlt => h.2 (decide_eq_true hlt))

theorem calc_advertised_window_candidate_exact (base w : UInt64)
    (h : base.toNat + w.toNat ≤ QUIC_VARINT_MAX.toNat) :
    (calc_advertised_window_candidate base w).toNat = base.toNat + w.toNat := by
  have hmax : QUIC_VARINT_MAX.toNat = 0x3FFFFFFFFFFFFFFF := by decide
  have hno_ovf : base.toNat + w.toNat < 2 ^ 64 := by omega
  have hsum : (base + w).toNat = base.toNat + w.toNat := by
    rw [UInt64.toNat_add, Nat.mod_eq_of_lt hno_ovf]
  have hnot_lt : ¬ (base + w < base) := by
    intro hh; have := UInt64.lt_iff_toNat_lt.mp hh; omega
  have hnot_gt : ¬ (base + w > QUIC_VARINT_MAX) := by
    intro hh; have := UInt64.lt_iff_toNat_lt.mp hh; omega
  simp only [calc_advertised_window_candidate, hnot_lt, hnot_gt,
             decide_false, Bool.or_self, Bool.false_eq_true, ↓reduceIte,
             Id.run, pure, Pure.pure]
  exact hsum

theorem calc_advertised_window_candidate_sat (base w : UInt64)
    (h : QUIC_VARINT_MAX.toNat ≤ base.toNat + w.toNat) :
    calc_advertised_window_candidate base w = QUIC_VARINT_MAX := by
  have hmax : QUIC_VARINT_MAX.toNat = 0x3FFFFFFFFFFFFFFF := by decide
  simp only [calc_advertised_window_candidate, QUIC_VARINT_MAX, Id.run, pure, Pure.pure]
  by_cases hovf : base.toNat + w.toNat < 2 ^ 64
  · have hsum : (base + w).toNat = base.toNat + w.toNat := by
      rw [UInt64.toNat_add, Nat.mod_eq_of_lt hovf]
    by_cases heq : base.toNat + w.toNat = 0x3FFFFFFFFFFFFFFF
    · have hw_eq : base + w = 0x3FFFFFFFFFFFFFFF := by
        apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
        change (base + w).toNat = (0x3FFFFFFFFFFFFFFF : UInt64).toNat
        have hqm : (0x3FFFFFFFFFFFFFFF : UInt64).toNat = 0x3FFFFFFFFFFFFFFF := by decide
        omega
      split
      · rfl
      · exact hw_eq
    · have hgt : base + w > 0x3FFFFFFFFFFFFFFF :=
        UInt64.lt_iff_toNat_lt.mpr (by
          rw [hsum]
          have hqm : (0x3FFFFFFFFFFFFFFF : UInt64).toNat = 0x3FFFFFFFFFFFFFFF := by decide
          omega)
      simp [hgt]
  · have hlt : base + w < base := by
      apply UInt64.lt_iff_toNat_lt.mpr
      have hb : w.toNat < 2 ^ 64 := w.toBitVec.isLt
      have ha : base.toNat < 2 ^ 64 := base.toBitVec.isLt
      rw [UInt64.toNat_add, Nat.mod_eq_sub_mod (by omega), Nat.mod_eq_of_lt (by omega)]
      omega
    simp [hlt]

-- ---- Connection window update (RFC 9000 §4.2) ----

theorem check_conn_window_update_reject_unchanged (fc : QuicFlowControl)
    (hrej : (check_conn_window_update fc).2.1 = false) :
    (check_conn_window_update fc).1 = 0 ∧ (check_conn_window_update fc).2.2 = fc := by
  simp only [check_conn_window_update, Id.run, pure, Pure.pure] at hrej ⊢
  repeat' split at hrej
  all_goals try (simp_all; done)
  all_goals simp_all

theorem check_conn_window_update_ok_spec (fc : QuicFlowControl)
    (hok : (check_conn_window_update fc).2.1 = true) :
    let res := check_conn_window_update fc
    let new_max := res.1
    let fc' := res.2.2
    calc_unspent_credit fc.max_data_local fc.bytes_read_total <
      calc_window_renewal_threshold fc.local_window_size ∧
    fc.last_advertised_max_data < new_max ∧
    new_max ≤ QUIC_VARINT_MAX ∧
    fc'.max_data_local = new_max ∧
    fc'.last_advertised_max_data = new_max := by
  simp only [check_conn_window_update, Id.run, pure, Pure.pure] at hok ⊢
  split at hok
  · simp at hok
  · rename_i hlt_thr
    split at hok
    · simp at hok
    · rename_i hgt_adv
      have hthr : calc_unspent_credit fc.max_data_local fc.bytes_read_total <
          calc_window_renewal_threshold fc.local_window_size := by
        simpa using hlt_thr
      have hadv : fc.last_advertised_max_data <
          calc_advertised_window_candidate fc.bytes_read_total fc.local_window_size := by
        simpa using hgt_adv
      simp only [hlt_thr, hgt_adv, ↓reduceIte]
      exact ⟨hthr, hadv, calc_advertised_window_candidate_le_max _ _, rfl, rfl⟩

theorem check_conn_window_update_monotone (fc : QuicFlowControl) :
    fc.last_advertised_max_data ≤ (check_conn_window_update fc).2.2.last_advertised_max_data := by
  cases h : (check_conn_window_update fc).2.1
  · rw [(check_conn_window_update_reject_unchanged fc h).2]
    exact UInt64.le_refl _
  · have hspec := check_conn_window_update_ok_spec fc h
    rw [hspec.2.2.2.2]
    exact UInt64.le_of_lt hspec.2.1

theorem check_conn_window_update_preserves_bound (fc : QuicFlowControl)
    (h : fc.max_data_local ≤ QUIC_VARINT_MAX) :
    (check_conn_window_update fc).2.2.max_data_local ≤ QUIC_VARINT_MAX := by
  cases hok : (check_conn_window_update fc).2.1
  · rw [(check_conn_window_update_reject_unchanged fc hok).2]; exact h
  · have hspec := check_conn_window_update_ok_spec fc hok
    rw [hspec.2.2.2.1]
    exact hspec.2.2.1

end WingProofs.QuicFlowProps

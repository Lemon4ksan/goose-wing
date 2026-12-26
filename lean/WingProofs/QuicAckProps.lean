-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Pure-kernel formal proofs over `WingProofs.Gen.QuicAck`
-- (translated from goose-wing/quic/AckFrame.goose, RFC 9000 §13.4.2.1 & RFC 9002 §5.3/§6.2).
import WingProofs.Gen.QuicAck

namespace WingProofs.QuicAckProps

open Hiss
open WingProofs.Gen.QuicAck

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
    unfold Nat.min; rw [Nat.min_def]; split <;> omega
  · simp only [h, ite_false]
    have hmask : (0 - ((0 : UInt64) &&& 1)) = 0 := by decide
    rw [hmask]
    have hor : ((a + b) ||| 0) = a + b := by
      apply UInt64.eq_of_toBitVec_eq; exact BitVec.or_zero
    rw [hor, hadd]
    have hge : ¬ ((a + b).toNat < a.toNat) := fun hl => h (UInt64.lt_iff_toNat_lt.mpr hl)
    rw [hadd] at hge
    unfold Nat.min; rw [Nat.min_def]; split <;> omega

private theorem add_sat_u64_ge_left (a b : UInt64) : a ≤ add_sat_u64 a b := by
  rw [UInt64.le_iff_toNat_le, add_sat_u64_toNat]
  unfold Nat.min; rw [Nat.min_def]
  have ha : a.toNat < 2 ^ 64 := a.toBitVec.isLt
  split <;> omega

private theorem add_sat_u64_ge_right (a b : UInt64) : b ≤ add_sat_u64 a b := by
  rw [UInt64.le_iff_toNat_le, add_sat_u64_toNat]
  unfold Nat.min; rw [Nat.min_def]
  have hb : b.toNat < 2 ^ 64 := b.toBitVec.isLt
  split <;> omega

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

private theorem shl_sat_u64_ge_base (base : UInt64) (shift : UInt32) :
    base ≤ shl_sat_u64 base shift := by
  unfold shl_sat_u64 U64_MAX
  simp only [Id.run, pure, Pure.pure]
  by_cases hb : base = 0
  · subst hb; simp only [beq_self_eq_true, ite_true]; exact UInt64.le_refl _
  · have hb_f : (base == 0) = false := beq_false_of_ne hb
    simp only [hb_f, Bool.false_eq_true, ite_false]
    by_cases hs : shift ≥ 64
    · simp only [hs, ite_true]
      rw [UInt64.le_iff_toNat_le]
      have hmax : (0xFFFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 64 - 1 := by decide
      have hlt : base.toNat < 2 ^ 64 := base.toBitVec.isLt
      rw [hmax]; omega
    · simp only [hs, ite_false]
      by_cases hov : (Hiss.shr (Hiss.shl base shift) shift != base)
      · simp only [hov, ite_true]
        rw [UInt64.le_iff_toNat_le]
        have hmax : (0xFFFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 64 - 1 := by decide
        have hlt : base.toNat < 2 ^ 64 := base.toBitVec.isLt
        rw [hmax]; omega
      · have hov_f : (Hiss.shr (Hiss.shl base shift) shift != base) = false := by
          cases hc : (Hiss.shr (Hiss.shl base shift) shift != base) <;> simp_all
        simp only [hov_f, Bool.false_eq_true, ite_false]
        have heq : Hiss.shr (Hiss.shl base shift) shift = base := by
          cases hc : (Hiss.shr (Hiss.shl base shift) shift == base)
          · simp only [bne, hc, Bool.not_false] at hov_f; cases hov_f
          · exact beq_iff_eq.mp hc
        have hle : (Hiss.shr (Hiss.shl base shift) shift).toNat ≤ (Hiss.shl base shift).toNat := by
          rw [shr_u64_u32_eq, UInt64.toNat_shiftRight, Nat.shiftRight_eq_div_pow]
          exact Nat.div_le_self _ _
        have heq_n := congrArg UInt64.toNat heq
        rw [UInt64.le_iff_toNat_le]
        omega

private theorem shl_sat_u64_monotone_base (a b : UInt64) (shift : UInt32)
    (hab : a ≤ b) : shl_sat_u64 a shift ≤ shl_sat_u64 b shift := by
  unfold shl_sat_u64 U64_MAX
  simp only [Id.run, pure, Pure.pure]
  have hab_n : a.toNat ≤ b.toNat := UInt64.le_iff_toNat_le.mp hab
  by_cases ha : a = 0
  · subst ha
    simp only [beq_self_eq_true, ite_true]
    rw [UInt64.le_iff_toNat_le]
    have h0 : (0 : UInt64).toNat = 0 := rfl
    rw [h0]; exact Nat.zero_le _
  · have ha_f : (a == 0) = false := beq_false_of_ne ha
    have ha_pos : a.toNat > 0 := Classical.byContradiction fun hz =>
      ha (UInt64.toNat_inj.mp (by have : (0 : UInt64).toNat = 0 := rfl; omega))
    have hb_ne : (b == 0) = false :=
      beq_false_of_ne (fun h => by subst h; have : (0 : UInt64).toNat = 0 := rfl; omega)
    simp only [ha_f, hb_ne, Bool.false_eq_true, ite_false]
    by_cases hs : shift ≥ 64
    · simp only [hs, ite_true]; exact UInt64.le_refl _
    · simp only [hs, ite_false]
      have hs_lt : shift.toNat < 64 := Classical.byContradiction fun hge =>
        hs (UInt32.le_iff_toNat_le.mpr (by
          have h64 : (64 : UInt32).toNat = 64 := by decide
          omega))
      have hm : (UInt64.ofNat (shift.toNat % 64)).toNat % 64 = shift.toNat := by
        simp only [UInt64.toNat_ofNat', Nat.mod_eq_of_lt hs_lt]
        have : shift.toNat % 2 ^ 64 = shift.toNat := Nat.mod_eq_of_lt (by omega)
        rw [this, Nat.mod_eq_of_lt hs_lt]
      have hsh_a : (Hiss.shl a shift).toNat = (a.toNat * 2 ^ shift.toNat) % 2 ^ 64 := by
        rw [shl_u64_u32_eq, UInt64.toNat_shiftLeft, hm, Nat.shiftLeft_eq]
      have hsh_b : (Hiss.shl b shift).toNat = (b.toNat * 2 ^ shift.toNat) % 2 ^ 64 := by
        rw [shl_u64_u32_eq, UInt64.toNat_shiftLeft, hm, Nat.shiftLeft_eq]
      have hbp_of_ok : (Hiss.shr (Hiss.shl b shift) shift == b) = true →
          b.toNat * 2 ^ shift.toNat < 2 ^ 64 := fun hok => by
        have hbe : Hiss.shr (Hiss.shl b shift) shift = b := beq_iff_eq.mp hok
        exact Classical.byContradiction fun hge => by
          have hmod_lt : (b.toNat * 2 ^ shift.toNat) % 2 ^ 64 < 2 ^ 64 := Nat.mod_lt _ (by decide)
          have hlt1 : (b.toNat * 2 ^ shift.toNat) % 2 ^ 64 < b.toNat * 2 ^ shift.toNat := by omega
          have hdiv : ((b.toNat * 2 ^ shift.toNat) % 2 ^ 64) / 2 ^ shift.toNat < b.toNat :=
            Nat.div_lt_of_lt_mul (by simpa [Nat.mul_comm] using hlt1)
          have hbe_n := congrArg UInt64.toNat hbe
          rw [shr_u64_u32_eq, UInt64.toNat_shiftRight, hm, Nat.shiftRight_eq_div_pow, hsh_b] at hbe_n
          omega
      by_cases hov_a : (Hiss.shr (Hiss.shl a shift) shift != a)
      · simp only [hov_a, ite_true]
        by_cases hov_b : (Hiss.shr (Hiss.shl b shift) shift != b)
        · simp only [hov_b, ite_true]; exact UInt64.le_refl _
        · exfalso
          have hok_b : (Hiss.shr (Hiss.shl b shift) shift == b) = true := by
            cases hc : (Hiss.shr (Hiss.shl b shift) shift == b)
            · exfalso; apply hov_b; simp only [bne, hc, Bool.not_false]
            · rfl
          have hbp := hbp_of_ok hok_b
          have hap : a.toNat * 2 ^ shift.toNat < 2 ^ 64 :=
            Nat.lt_of_le_of_lt (Nat.mul_le_mul_right _ hab_n) hbp
          have hae : Hiss.shr (Hiss.shl a shift) shift = a := by
            apply UInt64.toNat_inj.mp
            rw [shr_u64_u32_eq, UInt64.toNat_shiftRight, hm, Nat.shiftRight_eq_div_pow, hsh_a,
              Nat.mod_eq_of_lt hap, Nat.mul_div_cancel _ (Nat.two_pow_pos _)]
          simp only [hae, bne, beq_self_eq_true, Bool.not_true] at hov_a
          cases hov_a
      · have hov_af : (Hiss.shr (Hiss.shl a shift) shift != a) = false := by
          cases hc : (Hiss.shr (Hiss.shl a shift) shift != a) <;> simp_all
        simp only [hov_af, Bool.false_eq_true, ite_false]
        by_cases hov_b : (Hiss.shr (Hiss.shl b shift) shift != b)
        · simp only [hov_b, ite_true]
          rw [UInt64.le_iff_toNat_le]
          have hmax : (0xFFFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 64 - 1 := by decide
          have hlt := (Hiss.shl a shift).toBitVec.isLt
          rw [hmax]; omega
        · have hov_bf : (Hiss.shr (Hiss.shl b shift) shift != b) = false := by
            cases hc : (Hiss.shr (Hiss.shl b shift) shift != b) <;> simp_all
          simp only [hov_bf, Bool.false_eq_true, ite_false]
          have hok_b : (Hiss.shr (Hiss.shl b shift) shift == b) = true := by
            cases hc : (Hiss.shr (Hiss.shl b shift) shift == b)
            · simp only [bne, hc, Bool.not_false] at hov_bf; cases hov_bf
            · rfl
          have hbp := hbp_of_ok hok_b
          have hap : a.toNat * 2 ^ shift.toNat < 2 ^ 64 :=
            Nat.lt_of_le_of_lt (Nat.mul_le_mul_right _ hab_n) hbp
          rw [UInt64.le_iff_toNat_le, hsh_a, hsh_b, Nat.mod_eq_of_lt hap, Nat.mod_eq_of_lt hbp]
          exact Nat.mul_le_mul_right _ hab_n

theorem update_rtt_first_sample (rtt : RttState) (latest_rtt ack_delay now_us : UInt64) (hc : Bool)
    (hfirst : rtt.first_sample_time_us = 0) :
    let r' := update_rtt rtt latest_rtt ack_delay hc now_us
    r'.latest_rtt_us = latest_rtt ∧
    r'.min_rtt_us = latest_rtt ∧
    r'.smoothed_rtt_us = latest_rtt ∧
    r'.rttvar_us.toNat = latest_rtt.toNat / 2 ∧
    1 ≤ r'.first_sample_time_us := by
  unfold update_rtt
  simp only [hfirst, beq_self_eq_true, ite_true, Id.run, pure, Pure.pure]
  refine ⟨trivial, trivial, trivial, ?_, ?_⟩
  · rw [shr_u64_nat_eq, UInt64.toNat_shiftRight]
    have h1 : (UInt64.ofNat (1 % 64)).toNat % 64 = 1 := by decide
    rw [h1, Nat.shiftRight_eq_div_pow]
  · unfold Hiss.max
    by_cases h : now_us < 1
    · simp only [h, ite_true]; exact UInt64.le_refl _
    · simp only [h, ite_false]
      rw [UInt64.le_iff_toNat_le]
      exact Classical.byContradiction fun hlt => h (UInt64.lt_iff_toNat_lt.mpr (by omega))

theorem update_rtt_min_rtt_monotone (rtt : RttState) (latest_rtt ack_delay now_us : UInt64) (hc : Bool)
    (hinit : rtt.first_sample_time_us ≠ 0) :
    let r' := update_rtt rtt latest_rtt ack_delay hc now_us
    r'.min_rtt_us ≤ rtt.min_rtt_us ∧ r'.min_rtt_us ≤ latest_rtt ∧
    r'.latest_rtt_us = latest_rtt ∧ r'.first_sample_time_us = rtt.first_sample_time_us := by
  unfold update_rtt
  have hne : (rtt.first_sample_time_us == 0) = false := beq_false_of_ne hinit
  simp only [hne, Bool.false_eq_true, ite_false, Id.run, pure, Pure.pure]
  have hmin : Hiss.min rtt.min_rtt_us latest_rtt ≤ rtt.min_rtt_us ∧
      Hiss.min rtt.min_rtt_us latest_rtt ≤ latest_rtt := by
    unfold Hiss.min
    by_cases hlt : latest_rtt < rtt.min_rtt_us
    · simp only [hlt, ite_true]
      exact ⟨UInt64.le_of_lt hlt, UInt64.le_refl _⟩
    · simp only [hlt, ite_false]
      have hle : rtt.min_rtt_us ≤ latest_rtt := by
        rw [UInt64.le_iff_toNat_le]
        exact Classical.byContradiction fun hl => hlt (UInt64.lt_iff_toNat_lt.mpr (by omega))
      exact ⟨UInt64.le_refl _, hle⟩
  split <;> split <;> exact ⟨hmin.1, hmin.2, rfl, rfl⟩

theorem validate_ecn_failed_absorbing (space : PnSpaceState) (ack : AckFrame) (pkts : UInt64)
    (hf : space.ecn_state = QuicEcnState.Failed) :
    validate_ecn space ack pkts = (0, false, space) := by
  unfold validate_ecn
  simp [hf]

theorem validate_ecn_bleaching_fails (space : PnSpaceState) (ack : AckFrame) (pkts : UInt64)
    (hno : ack.is_ecn = false) (hpkts : pkts > 0) :
    let (ce, ok, s') := validate_ecn space ack pkts
    ce = 0 ∧ ok = false ∧ s'.ecn_state = QuicEcnState.Failed := by
  unfold validate_ecn
  cases hs : space.ecn_state <;> simp [hs, hno, hpkts]

theorem validate_ecn_decreasing_fails (space : PnSpaceState) (ack : AckFrame) (pkts : UInt64)
    (hecn : ack.is_ecn = true)
    (hdec : ack.ect0_count < space.largest_acked_ect0 ∨
            ack.ect1_count < space.largest_acked_ect1 ∨
            ack.ecn_ce_count < space.largest_acked_ce) :
    let (ce, ok, s') := validate_ecn space ack pkts
    ce = 0 ∧ ok = false ∧ s'.ecn_state = QuicEcnState.Failed := by
  unfold validate_ecn
  cases hs : space.ecn_state
  all_goals try (simp [hs]; done)
  all_goals rcases hdec with h | h | h <;> simp [hs, hecn, h]

theorem validate_ecn_exceeds_sent_fails (space : PnSpaceState) (ack : AckFrame) (pkts : UInt64)
    (hecn : ack.is_ecn = true)
    (hex : add_sat_u64 ack.ect0_count ack.ecn_ce_count > space.tx_ect0_sent) :
    let (ce, ok, s') := validate_ecn space ack pkts
    ce = 0 ∧ ok = false ∧ s'.ecn_state = QuicEcnState.Failed := by
  unfold validate_ecn
  simp only [hecn, Bool.not_true, Bool.false_eq_true, ite_false, Id.run, pure, Pure.pure]
  by_cases hf : space.ecn_state == QuicEcnState.Failed
  · simp only [hf, ite_true]
    exact ⟨trivial, trivial, beq_iff_eq.mp hf⟩
  · have hff : (space.ecn_state == QuicEcnState.Failed) = false := by
      cases hc : (space.ecn_state == QuicEcnState.Failed) <;> simp_all
    simp only [hff, Bool.false_eq_true, ite_false]
    split
    · exact ⟨rfl, rfl, rfl⟩
    · split
      · exact ⟨rfl, rfl, rfl⟩
      · simp

theorem validate_ecn_success_postcondition (space : PnSpaceState) (ack : AckFrame) (pkts : UInt64)
    (hecn : ack.is_ecn = true)
    (hok : (validate_ecn space ack pkts).2.1 = true) :
    let (ce, _, s') := validate_ecn space ack pkts
    ce.toNat = ack.ecn_ce_count.toNat - space.largest_acked_ce.toNat ∧
    space.largest_acked_ect0 ≤ s'.largest_acked_ect0 ∧
    space.largest_acked_ce ≤ s'.largest_acked_ce ∧
    s'.largest_acked_ect1 = space.largest_acked_ect1 ∧
    s'.ecn_state ≠ QuicEcnState.Failed := by
  unfold validate_ecn at hok ⊢
  simp only [hecn, Bool.not_true, Bool.false_eq_true, ite_false, Id.run, pure, Pure.pure] at hok ⊢
  by_cases hnf : (space.ecn_state == QuicEcnState.Failed)
  · simp [hnf] at hok
  · have hnff : (space.ecn_state == QuicEcnState.Failed) = false := by
      cases hc : (space.ecn_state == QuicEcnState.Failed) <;> simp_all
    simp only [hnff, Bool.false_eq_true, ite_false] at hok ⊢
    by_cases hmono : (((ack.ect0_count < space.largest_acked_ect0) ||
        (ack.ect1_count < space.largest_acked_ect1)) || (ack.ecn_ce_count < space.largest_acked_ce))
    · simp [hmono] at hok
    · have hmonof : ((((ack.ect0_count < space.largest_acked_ect0) ||
          (ack.ect1_count < space.largest_acked_ect1)) || (ack.ecn_ce_count < space.largest_acked_ce))) = false := by
        cases hc : (((ack.ect0_count < space.largest_acked_ect0) ||
          (ack.ect1_count < space.largest_acked_ect1)) || (ack.ecn_ce_count < space.largest_acked_ce)) <;> simp_all
      simp only [hmonof, Bool.false_eq_true, ite_false] at hok ⊢
      cases hcap_delta : ((add_sat_u64 (sub_sat_u64 ack.ect0_count space.largest_acked_ect0)
          (sub_sat_u64 ack.ecn_ce_count space.largest_acked_ce) < pkts) ||
          (ack.ect1_count > space.largest_acked_ect1))
      · simp only [hcap_delta, Bool.false_eq_true, ite_false] at hok ⊢
        by_cases hsent : add_sat_u64 ack.ect0_count ack.ecn_ce_count > space.tx_ect0_sent
        · simp only [hsent, ite_true] at hok; cases hok
        · simp only [hsent, ite_false] at hok ⊢
          have h0 : ¬ (ack.ect0_count < space.largest_acked_ect0) := fun h => hmono (by simp [h])
          have h1lt : ¬ (ack.ect1_count < space.largest_acked_ect1) := fun h => hmono (by simp [h])
          have hce : ¬ (ack.ecn_ce_count < space.largest_acked_ce) := fun h => hmono (by simp [h])
          have hdelta : ¬ (ack.ect1_count > space.largest_acked_ect1) := fun h => by
            simp [h] at hcap_delta
          have h0_le : space.largest_acked_ect0 ≤ ack.ect0_count := by
            rw [UInt64.le_iff_toNat_le]
            exact Classical.byContradiction fun hlt => h0 (UInt64.lt_iff_toNat_lt.mpr (by omega))
          have hce_le : space.largest_acked_ce ≤ ack.ecn_ce_count := by
            rw [UInt64.le_iff_toNat_le]
            exact Classical.byContradiction fun hlt => hce (UInt64.lt_iff_toNat_lt.mpr (by omega))
          have h1_eq : ack.ect1_count = space.largest_acked_ect1 := by
            apply UInt64.toNat_inj.mp
            have ha : ¬ (ack.ect1_count.toNat < space.largest_acked_ect1.toNat) :=
              fun h => h1lt (UInt64.lt_iff_toNat_lt.mpr h)
            have hb : ¬ (space.largest_acked_ect1.toNat < ack.ect1_count.toNat) :=
              fun h => hdelta (UInt64.lt_iff_toNat_lt.mpr h)
            omega
          have hst_nf : space.ecn_state ≠ QuicEcnState.Failed := fun heq => hnf (beq_iff_eq.mpr heq)
          cases hzero : (((space.ecn_state != QuicEcnState.Capable) && (pkts > 0)) &&
              (sub_sat_u64 ack.ect0_count space.largest_acked_ect0 == 0))
          · simp only [hzero, Bool.false_eq_true, ite_false] at hok ⊢
            cases hcap2 : (((pkts > 0) && (sub_sat_u64 ack.ect0_count space.largest_acked_ect0 > 0)) &&
                (space.ecn_state != QuicEcnState.Capable))
            · simp only [Bool.false_eq_true, ite_false]
              exact ⟨sub_sat_u64_toNat _ _, h0_le, hce_le, h1_eq, hst_nf⟩
            · simp only [ite_true]
              exact ⟨sub_sat_u64_toNat _ _, h0_le, hce_le, h1_eq, by decide⟩
          · simp only [hzero, ite_true] at hok; cases hok
      · simp only [hcap_delta, ite_true] at hok; cases hok

theorem compute_pto_duration_ge_granularity (rtt : RttState) (pto_count : UInt32) (is_app : Bool) :
    QUIC_TIMER_GRANULARITY_US ≤ compute_pto_duration rtt pto_count is_app := by
  unfold compute_pto_duration Hiss.max
  simp only [Id.run, pure, Pure.pure]
  have hvar : QUIC_TIMER_GRANULARITY_US ≤
      if mul_sat_u64 rtt.rttvar_us 4 < QUIC_TIMER_GRANULARITY_US
      then QUIC_TIMER_GRANULARITY_US else mul_sat_u64 rtt.rttvar_us 4 := by
    split
    · exact UInt64.le_refl _
    · rename_i hge
      rw [UInt64.le_iff_toNat_le]
      exact Classical.byContradiction fun hlt => hge (UInt64.lt_iff_toNat_lt.mpr (by omega))
  have hdur1 : QUIC_TIMER_GRANULARITY_US ≤
      add_sat_u64 rtt.smoothed_rtt_us
        (if mul_sat_u64 rtt.rttvar_us 4 < QUIC_TIMER_GRANULARITY_US
         then QUIC_TIMER_GRANULARITY_US else mul_sat_u64 rtt.rttvar_us 4) :=
    UInt64.le_trans hvar (add_sat_u64_ge_right _ _)
  cases is_app
  · simp only [Bool.false_eq_true, ite_false]
    exact UInt64.le_trans hdur1 (shl_sat_u64_ge_base _ _)
  · simp only [ite_true]
    have hdur2 := UInt64.le_trans hdur1 (add_sat_u64_ge_left _ rtt.max_ack_delay_us)
    exact UInt64.le_trans hdur2 (shl_sat_u64_ge_base _ _)

theorem compute_pto_duration_app_ge_non_app (rtt : RttState) (pto_count : UInt32) :
    compute_pto_duration rtt pto_count false ≤ compute_pto_duration rtt pto_count true := by
  unfold compute_pto_duration
  simp only [Bool.false_eq_true, ite_false, ite_true, Id.run, pure, Pure.pure]
  exact shl_sat_u64_monotone_base _ _ _ (add_sat_u64_ge_left _ _)

theorem compute_pto_duration_caps_at_16 (rtt : RttState) (pto_count : UInt32) (is_app : Bool)
    (h16 : 16 ≤ pto_count) :
    compute_pto_duration rtt pto_count is_app = compute_pto_duration rtt 16 is_app := by
  unfold compute_pto_duration Hiss.min
  have h16_self : ¬ ((16 : UInt32) < 16) := by decide
  by_cases hgt : (16 : UInt32) < pto_count
  · simp [hgt, h16_self]
  · have heq : pto_count = 16 := by
      apply UInt32.toNat_inj.mp
      have h1 := UInt32.le_iff_toNat_le.mp h16
      have h2 : ¬ ((16 : UInt32).toNat < pto_count.toNat) := fun h => hgt (UInt32.lt_iff_toNat_lt.mpr h)
      omega
    subst heq; rfl

end WingProofs.QuicAckProps

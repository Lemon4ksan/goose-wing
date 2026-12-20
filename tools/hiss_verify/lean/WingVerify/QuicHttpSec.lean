-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingModels.QuicInternal`, `WingModels.QuicConnInternal`,
-- `WingModels.QuicPacket`, `WingModels.SecuritySsrf`, `WingModels.SecurityPolicy`,
-- and `WingModels.HttpFreshness`. Pure kernel proofs (zero bv_decide / native axioms).
import Std.Do
import WingModels.QuicInternal
import WingModels.QuicConnInternal
import WingModels.QuicPacket
import WingModels.SecuritySsrf
import WingModels.SecurityPolicy
import WingModels.HttpFreshness

namespace WingVerify.QuicHttpSec

open Hiss
open WingModels.QuicInternal
open WingModels.QuicConnInternal
open WingModels.QuicPacket
open WingModels.SecuritySsrf
open WingModels.SecurityPolicy
open WingModels.HttpFreshness

-- ---- QUIC anti-amplification, flow control & stream IDs (RFC 9000) ---------

theorem path_amplification_limit_spec (rx : UInt64) :
    path_amplification_limit rx =
      .ok (if rx > 0xFFFFFFFFFFFFFFFF / 3 then 0xFFFFFFFFFFFFFFFF else rx * 3) := by
  have hd : Hiss.div (0xFFFFFFFFFFFFFFFF : UInt64) 3 =
      .ok ((0xFFFFFFFFFFFFFFFF : UInt64) / 3) := by decide
  unfold path_amplification_limit
  rw [hd]
  simp only [bind, Except.bind, pure, Except.pure]
  split <;> rfl

theorem calc_amplification_limit_matches_internal (rx : UInt64) :
    calc_amplification_limit rx = path_amplification_limit rx := by
  rfl

theorem path_amplification_limit_no_overflow (rx : UInt64)
    (h : rx.toNat ≤ (0xFFFFFFFFFFFFFFFF : UInt64).toNat / 3) :
    ∃ lim, path_amplification_limit rx = .ok lim ∧ lim.toNat = 3 * rx.toNat := by
  rw [path_amplification_limit_spec]
  have hle : rx ≤ 0xFFFFFFFFFFFFFFFF / 3 :=
    UInt64.le_iff_toNat_le.mpr (by simpa [UInt64.toNat_div] using h)
  have hnot : ¬(rx > 0xFFFFFFFFFFFFFFFF / 3) := UInt64.not_lt.mpr hle
  have hmax : (0xFFFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 64 - 1 := by decide
  have hdiv : (0xFFFFFFFFFFFFFFFF : UInt64).toNat / 3 = 6148914691236517205 := by decide
  refine ⟨rx * 3, by simp only [hnot, ↓reduceIte], ?_⟩
  rw [UInt64.toNat_mul, show (3 : UInt64).toNat = 3 from rfl,
    Nat.mod_eq_of_lt (by omega)]
  omega

theorem path_amplification_limit_saturates (rx : UInt64)
    (h : rx.toNat > (0xFFFFFFFFFFFFFFFF : UInt64).toNat / 3) :
    path_amplification_limit rx = .ok 0xFFFFFFFFFFFFFFFF := by
  rw [path_amplification_limit_spec]
  have hgt : rx > 0xFFFFFFFFFFFFFFFF / 3 :=
    UInt64.lt_iff_toNat_lt.mpr (by simpa [UInt64.toNat_div] using h)
  simp only [hgt, ↓reduceIte]

theorem path_amplification_limit_total (rx : UInt64) :
    ∃ lim, path_amplification_limit rx = .ok lim := by
  rw [path_amplification_limit_spec]
  exact ⟨_, rfl⟩

theorem path_amplification_limit_never_exceeds_3x (rx lim : UInt64)
    (h : path_amplification_limit rx = .ok lim) :
    lim.toNat ≤ 3 * rx.toNat := by
  rw [path_amplification_limit_spec] at h
  cases h
  have hmax : (0xFFFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 64 - 1 := by decide
  have hdiv : (0xFFFFFFFFFFFFFFFF : UInt64).toNat / 3 = 6148914691236517205 := by decide
  by_cases hgt : rx > 0xFFFFFFFFFFFFFFFF / 3
  · have hn : rx.toNat > 6148914691236517205 := by
      have := UInt64.lt_iff_toNat_lt.mp hgt
      rw [UInt64.toNat_div, show (3 : UInt64).toNat = 3 from rfl, hdiv] at this
      omega
    simp only [hgt, ↓reduceIte, hmax]
    omega
  · have hn : rx.toNat ≤ 6148914691236517205 := by
      have := UInt64.le_iff_toNat_le.mp (UInt64.not_lt.mp hgt)
      rw [UInt64.toNat_div, show (3 : UInt64).toNat = 3 from rfl, hdiv] at this
      omega
    simp only [hgt, ↓reduceIte]
    rw [UInt64.toNat_mul, show (3 : UInt64).toNat = 3 from rfl, Nat.mod_eq_of_lt (by omega)]
    omega

theorem path_amplification_limit_monotone (rx1 rx2 l1 l2 : UInt64)
    (hle : rx1 ≤ rx2)
    (h1 : path_amplification_limit rx1 = .ok l1)
    (h2 : path_amplification_limit rx2 = .ok l2) :
    l1 ≤ l2 := by
  rw [path_amplification_limit_spec] at h1 h2
  cases h1
  cases h2
  have hmax : (0xFFFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 64 - 1 := by decide
  have hdiv : (0xFFFFFFFFFFFFFFFF : UInt64).toNat / 3 = 6148914691236517205 := by decide
  have hle_n : rx1.toNat ≤ rx2.toNat := UInt64.le_iff_toNat_le.mp hle
  apply UInt64.le_iff_toNat_le.mpr
  by_cases hg1 : rx1 > 0xFFFFFFFFFFFFFFFF / 3
  · have hg2 : rx2 > 0xFFFFFFFFFFFFFFFF / 3 :=
      UInt64.lt_iff_toNat_lt.mpr (by have := UInt64.lt_iff_toNat_lt.mp hg1; omega)
    simp only [hg1, hg2, ↓reduceIte]
    exact Nat.le_refl _
  · have h1n : rx1.toNat ≤ 6148914691236517205 := by
      have := UInt64.le_iff_toNat_le.mp (UInt64.not_lt.mp hg1)
      rw [UInt64.toNat_div, show (3 : UInt64).toNat = 3 from rfl, hdiv] at this
      omega
    have hm1 : (rx1 * 3).toNat = rx1.toNat * 3 := by
      rw [UInt64.toNat_mul, show (3 : UInt64).toNat = 3 from rfl, Nat.mod_eq_of_lt (by omega)]
    by_cases hg2 : rx2 > 0xFFFFFFFFFFFFFFFF / 3
    · simp only [hg1, hg2, ↓reduceIte, hmax, hm1]
      omega
    · have h2n : rx2.toNat ≤ 6148914691236517205 := by
        have := UInt64.le_iff_toNat_le.mp (UInt64.not_lt.mp hg2)
        rw [UInt64.toNat_div, show (3 : UInt64).toNat = 3 from rfl, hdiv] at this
        omega
      have hm2 : (rx2 * 3).toNat = rx2.toNat * 3 := by
        rw [UInt64.toNat_mul, show (3 : UInt64).toNat = 3 from rfl, Nat.mod_eq_of_lt (by omega)]
      simp only [hg1, hg2, ↓reduceIte, hm1, hm2]
      omega

theorem calc_amplification_limit_never_exceeds_3x (rx lim : UInt64)
    (h : calc_amplification_limit rx = .ok lim) :
    lim.toNat ≤ 3 * rx.toNat :=
  path_amplification_limit_never_exceeds_3x rx lim h

theorem is_within_amplification_budget_iff (sent extra lim : UInt64) :
    is_within_amplification_budget sent extra lim = true ↔
      sent.toNat + extra.toNat ≤ lim.toNat := by
  unfold is_within_amplification_budget
  dsimp only [Id.run, pure, Pure.pure]
  have hmax : (0xFFFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 64 - 1 := by decide
  have hs : sent.toNat < 2 ^ 64 := sent.toBitVec.isLt
  have he : extra.toNat < 2 ^ 64 := extra.toBitVec.isLt
  have hl : lim.toNat < 2 ^ 64 := lim.toBitVec.isLt
  have hsub : (0xFFFFFFFFFFFFFFFF - sent).toNat = 2 ^ 64 - 1 - sent.toNat := by
    rw [UInt64.toNat_sub_of_le _ _ (UInt64.le_iff_toNat_le.mpr (by omega)), hmax]
  by_cases hfit : extra ≤ 0xFFFFFFFFFFFFFFFF - sent
  · have hle_n : extra.toNat ≤ 2 ^ 64 - 1 - sent.toNat := by
      have := UInt64.le_iff_toNat_le.mp hfit; omega
    have hadd : (sent + extra).toNat = sent.toNat + extra.toNat := by
      rw [UInt64.toNat_add, Nat.mod_eq_of_lt (by omega)]
    simp only [hfit, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
      decide_eq_true_eq, UInt64.le_iff_toNat_le, hadd]
  · have hgt_n : extra.toNat > 2 ^ 64 - 1 - sent.toNat := by
      have := UInt64.lt_iff_toNat_lt.mp (UInt64.not_le.mp hfit); omega
    simp only [show ¬(0xFFFFFFFFFFFFFFFF - sent ≥ extra) from hfit, decide_false,
      Bool.not_false, ↓reduceIte, Bool.false_eq_true, false_iff]
    omega

theorem amplification_budget_combined_sound (rx sent extra lim : UInt64)
    (hlim : calc_amplification_limit rx = .ok lim)
    (hok : is_within_amplification_budget sent extra lim = true) :
    sent.toNat + extra.toNat ≤ 3 * rx.toNat := by
  have h1 := (is_within_amplification_budget_iff sent extra lim).mp hok
  have h2 := calc_amplification_limit_never_exceeds_3x rx lim hlim
  omega

theorem calc_unspent_credit_spec (lim consumed : UInt64) :
    (calc_unspent_credit lim consumed).toNat = lim.toNat - consumed.toNat := by
  unfold calc_unspent_credit
  dsimp only [Id.run, pure, Pure.pure]
  split
  · rename_i hnot
    have hle : lim.toNat ≤ consumed.toNat :=
      UInt64.le_iff_toNat_le.mp (UInt64.not_lt.mp (by simpa using hnot))
    change 0 = lim.toNat - consumed.toNat; omega
  · rename_i hgt
    have hlt : consumed.toNat < lim.toNat := UInt64.lt_iff_toNat_lt.mp (by simpa using hgt)
    exact UInt64.toNat_sub_of_le lim consumed (UInt64.le_iff_toNat_le.mpr (by omega))

theorem calc_unspent_credit_zero_of_ge (lim consumed : UInt64) (h : lim ≤ consumed) :
    calc_unspent_credit lim consumed = 0 := by
  have hs := calc_unspent_credit_spec lim consumed
  have hle : lim.toNat ≤ consumed.toNat := UInt64.le_iff_toNat_le.mp h
  apply UInt64.eq_of_toBitVec_eq
  apply BitVec.eq_of_toNat_eq
  change (calc_unspent_credit lim consumed).toNat = 0
  omega

theorem calc_unspent_credit_conservation (lim consumed : UInt64) (h : consumed ≤ lim) :
    consumed + calc_unspent_credit lim consumed = lim := by
  have hs := calc_unspent_credit_spec lim consumed
  have hle : consumed.toNat ≤ lim.toNat := UInt64.le_iff_toNat_le.mp h
  have hlt : lim.toNat < 2 ^ 64 := lim.toBitVec.isLt
  apply UInt64.eq_of_toBitVec_eq
  apply BitVec.eq_of_toNat_eq
  change (consumed + calc_unspent_credit lim consumed).toNat = lim.toNat
  rw [UInt64.toNat_add, hs, Nat.mod_eq_of_lt (by omega)]
  omega

theorem calc_window_renewal_threshold_zero : calc_window_renewal_threshold 0 = 0 := by
  rfl

theorem calc_window_renewal_threshold_pos (w : UInt64) (hw : w > 0) :
    calc_window_renewal_threshold w ≥ 1 := by
  unfold calc_window_renewal_threshold Hiss.max
  dsimp only [Id.run, pure, Pure.pure]
  have hne : (w == 0) = false := beq_false_of_ne (UInt64.pos_iff_ne_zero.mp hw)
  simp only [hne, Bool.false_eq_true, ↓reduceIte]
  split
  · rename_i hlt; exact UInt64.le_of_lt hlt
  · exact UInt64.le_refl 1

theorem calc_window_renewal_threshold_spec (w : UInt64) (hw : w ≠ 0) :
    (calc_window_renewal_threshold w).toNat = Nat.max 1 (w.toNat / 2) := by
  unfold calc_window_renewal_threshold Hiss.max
  dsimp only [Id.run, pure, Pure.pure]
  have hne : (w == 0) = false := beq_false_of_ne hw
  have hshr : (Hiss.shr w 1).toNat = w.toNat / 2 := by
    rw [Hiss.shr_u64_nat_eq]
    change (w.toBitVec >>> ((UInt64.ofNat (1 % 64)).toBitVec % 64)).toNat = w.toNat / 2
    rw [BitVec.ushiftRight_eq',
      show ((UInt64.ofNat (1 % 64)).toBitVec % 64).toNat = 1 from by decide,
      BitVec.toNat_ushiftRight, Nat.shiftRight_eq_div_pow]
    change w.toNat / 2 ^ 1 = w.toNat / 2
    rw [Nat.pow_one]
  simp only [hne, Bool.false_eq_true, ↓reduceIte]
  split
  · rename_i hlt
    have hlt_n : 1 < w.toNat / 2 := by
      have := UInt64.lt_iff_toNat_lt.mp hlt
      rw [hshr] at this
      exact this
    rw [hshr]
    exact (Nat.max_eq_right (Nat.le_of_lt hlt_n)).symm
  · rename_i hnot
    have hle_n : w.toNat / 2 ≤ 1 := by
      have := UInt64.le_iff_toNat_le.mp (UInt64.not_lt.mp hnot)
      rw [hshr] at this
      exact this
    exact (Nat.max_eq_left hle_n).symm

theorem calc_window_renewal_threshold_le_window (w : UInt64) :
    calc_window_renewal_threshold w ≤ w := by
  by_cases hw : w = 0
  · subst hw; decide
  · have hpos : 0 < w.toNat := by
      cases Nat.eq_zero_or_pos w.toNat with
      | inl hz =>
          exfalso; apply hw
          apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq; exact hz
      | inr hp => exact hp
    apply UInt64.le_iff_toNat_le.mpr
    rw [calc_window_renewal_threshold_spec w hw]
    by_cases h1 : 1 ≤ w.toNat / 2
    · rw [show Nat.max 1 (w.toNat / 2) = w.toNat / 2 from Nat.max_eq_right h1]
      omega
    · rw [show Nat.max 1 (w.toNat / 2) = 1 from Nat.max_eq_left (by omega)]
      omega

theorem calc_safe_accumulate_bytes_monotone (cur delta : UInt64) :
    cur ≤ calc_safe_accumulate_bytes cur delta := by
  unfold calc_safe_accumulate_bytes
  dsimp only [Id.run, pure, Pure.pure]
  split
  · exact UInt64.le_refl cur
  · rename_i hnot
    exact UInt64.not_lt.mp hnot

theorem calc_safe_accumulate_bytes_exact (cur delta : UInt64) :
    (calc_safe_accumulate_bytes cur delta).toNat =
      if cur.toNat + delta.toNat < 2 ^ 64 then cur.toNat + delta.toNat else cur.toNat := by
  unfold calc_safe_accumulate_bytes
  dsimp only [Id.run, pure, Pure.pure]
  have hc : cur.toNat < 2 ^ 64 := cur.toBitVec.isLt
  have hd : delta.toNat < 2 ^ 64 := delta.toBitVec.isLt
  by_cases hfit : cur.toNat + delta.toNat < 2 ^ 64
  · have hadd : (cur + delta).toNat = cur.toNat + delta.toNat := by
      rw [UInt64.toNat_add, Nat.mod_eq_of_lt hfit]
    have hnot : ¬(cur + delta < cur) := by
      rw [UInt64.lt_iff_toNat_lt, hadd]
      omega
    simp only [hnot, hfit, ↓reduceIte, hadd]
  · have hadd : (cur + delta).toNat = cur.toNat + delta.toNat - 2 ^ 64 := by
      have hlt2 : cur.toNat + delta.toNat - 2 ^ 64 < 2 ^ 64 := by omega
      have hstep1 : (cur.toNat + delta.toNat) % 2 ^ 64 =
          ((cur.toNat + delta.toNat - 2 ^ 64) + 2 ^ 64) % 2 ^ 64 :=
        congrArg (fun x => x % 2 ^ 64) (Nat.sub_add_cancel (Nat.le_of_not_lt hfit)).symm
      have hstep2 := Nat.add_mod_right (cur.toNat + delta.toNat - 2 ^ 64) (2 ^ 64)
      have hstep3 := Nat.mod_eq_of_lt hlt2
      rw [UInt64.toNat_add, hstep1, hstep2, hstep3]
    have hlt : cur + delta < cur := by
      rw [UInt64.lt_iff_toNat_lt, hadd]
      omega
    simp only [hlt, hfit, ↓reduceIte]

theorem is_within_limit_iff (off len lim : UInt64) :
    is_within_limit off len lim = true ↔ off.toNat + len.toNat ≤ lim.toNat := by
  unfold is_within_limit
  dsimp only [Id.run, pure, Pure.pure]
  split
  · rename_i hgt
    have := UInt64.lt_iff_toNat_lt.mp (by simpa using hgt)
    constructor
    · intro h; simp at h
    · intro h; omega
  · rename_i hnot
    have hle : off ≤ lim := UInt64.not_lt.mp (by simpa using hnot)
    have hle_n := UInt64.le_iff_toNat_le.mp hle
    have hsub : (lim - off).toNat = lim.toNat - off.toNat :=
      UInt64.toNat_sub_of_le lim off hle
    simp only [decide_eq_true_eq, UInt64.le_iff_toNat_le, hsub]
    omega

theorem validate_recv_final_size_locked (est new_f bytes_recv consumed : UInt64) :
    validate_recv_final_size true est new_f bytes_recv consumed = true ↔ est = new_f := by
  simp [validate_recv_final_size, Id.run, pure, Pure.pure]

theorem validate_recv_final_size_monotonic (new_f bytes_recv consumed : UInt64) :
    validate_recv_final_size false 0 new_f bytes_recv consumed = true ↔
      new_f ≥ bytes_recv ∧ new_f ≥ consumed := by
  unfold validate_recv_final_size
  dsimp only [Id.run, pure, Pure.pure]
  by_cases h1 : new_f < bytes_recv
  · simp [h1, UInt64.not_le.mpr h1]
  · by_cases h2 : new_f < consumed
    · simp [h1, h2, UInt64.not_le.mpr h2]
    · simp [h1, h2, UInt64.not_lt.mp h1, UInt64.not_lt.mp h2]

theorem validate_recv_final_size_exact (has_final : Bool) (est new_f bytes_recv consumed : UInt64) :
    validate_recv_final_size has_final est new_f bytes_recv consumed = true ↔
      if has_final then est = new_f else new_f ≥ bytes_recv ∧ new_f ≥ consumed := by
  cases has_final
  · unfold validate_recv_final_size
    dsimp only [Id.run, pure, Pure.pure]
    by_cases h1 : new_f < bytes_recv
    · simp [h1, UInt64.not_le.mpr h1]
    · by_cases h2 : new_f < consumed
      · simp [h1, h2, UInt64.not_le.mpr h2]
      · simp [h1, h2, UInt64.not_lt.mp h1, UInt64.not_lt.mp h2]
  · simpa using validate_recv_final_size_locked est new_f bytes_recv consumed

theorem validate_recv_final_size_unique_once_locked
    (est f1 f2 r1 r2 c1 c2 : UInt64)
    (h1 : validate_recv_final_size true est f1 r1 c1 = true)
    (h2 : validate_recv_final_size true est f2 r2 c2 = true) :
    f1 = f2 := by
  have e1 := (validate_recv_final_size_locked est f1 r1 c1).mp h1
  have e2 := (validate_recv_final_size_locked est f2 r2 c2).mp h2
  exact e1.symm.trans e2

theorem int_cbrt_zero : int_cbrt 0 = .ok 0 := by
  rfl

-- Universal kernel proof of `int_cbrt` via `Std.Do.Spec.forIn_loop` (no Mathlib,
-- no changes to `Hiss/Prelude.lean`).
private theorem int64_add_toInt_small (a b : Int64)
    (h0 : 0 ≤ a.toInt + b.toInt) (hhi : a.toInt + b.toInt ≤ 5284490) :
    (a + b).toInt = a.toInt + b.toInt := by
  have hp : ((2 ^ 64 : Nat) : Int) = 18446744073709551616 := rfl
  rw [Int64.toInt_add]
  unfold Int.bmod
  dsimp only
  rw [hp, Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]

private theorem int64_sub_toInt_small (a b : Int64)
    (h0 : 0 ≤ a.toInt - b.toInt) (hhi : a.toInt - b.toInt ≤ 5284490) :
    (a - b).toInt = a.toInt - b.toInt := by
  have hp : ((2 ^ 64 : Nat) : Int) = 18446744073709551616 := rfl
  rw [Int64.toInt_sub]
  unfold Int.bmod
  dsimp only
  rw [hp, Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]

private theorem div_i64_two_ok (x : Int64) (h0 : 0 ≤ x.toInt) (hhi : x.toInt ≤ 5284490) :
    Hiss.div x 2 = .ok (Int64.ofNat (x.toInt.toNat / 2)) ∧
    (Int64.ofNat (x.toInt.toNat / 2)).toInt = x.toInt / 2 := by
  have hx : x.toInt = (x.toInt.toNat : Int) := by omega
  have htd : Int.tdiv x.toInt 2 = ((x.toInt.toNat / 2 : Nat) : Int) := by
    rw [hx]
    rfl
  have hwrap : (GooseInt.ofIntWrap ((x.toInt.toNat / 2 : Nat) : Int) : Int64) =
      Int64.ofNat (x.toInt.toNat / 2) := by
    change Int64.ofBitVec (BitVec.ofInt 64 ((x.toInt.toNat / 2 : Nat) : Int)) =
      Int64.ofBitVec (BitVec.ofNat 64 (x.toInt.toNat / 2))
    rw [BitVec.ofInt_natCast]
  constructor
  · unfold Hiss.div
    change (if ((2 : Int) == 0) then Except.error Abort.divByZero
      else if (((true && true) && (x.toInt == -(2 ^ 63 : Int))) && ((2 : Int) == -1)) then Except.error Abort.overflow
      else Except.ok (GooseInt.ofIntWrap (Int.tdiv x.toInt 2))) = _
    rw [htd, hwrap]
    simp
  · rw [Hiss.int64_toInt_ofNat_lt (by omega)]
    omega

private theorem cast_i64_u64_toNat_small (x : Int64) (h0 : 0 ≤ x.toInt) (hhi : x.toInt ≤ 2642245) :
    (Hiss.cast x : UInt64).toNat = x.toInt.toNat := by
  change (BitVec.ofInt 64 x.toInt).toNat = x.toInt.toNat
  have hx : x.toInt = (x.toInt.toNat : Int) := by omega
  rw [hx, BitVec.ofInt_natCast, BitVec.toNat_ofNat]
  exact Nat.mod_eq_of_lt (by omega)

private theorem div_u64_max_ok (m : UInt64) (hpos : 1 ≤ m.toNat) :
    Hiss.div (0xFFFFFFFFFFFFFFFF : UInt64) m = .ok ((0xFFFFFFFFFFFFFFFF : UInt64) / m) := by
  unfold Hiss.div
  have hne : ((m.toNat : Int) == 0) = false := beq_false_of_ne (by omega)
  have ht : Int.tdiv ((0xFFFFFFFFFFFFFFFF : UInt64).toNat : Int) (m.toNat : Int) =
      (((0xFFFFFFFFFFFFFFFF : UInt64).toNat / m.toNat : Nat) : Int) := rfl
  have hw : (GooseInt.ofIntWrap (((0xFFFFFFFFFFFFFFFF : UInt64).toNat / m.toNat : Nat) : Int) : UInt64) =
      (0xFFFFFFFFFFFFFFFF : UInt64) / m := by
    apply UInt64.eq_of_toBitVec_eq
    apply BitVec.eq_of_toNat_eq
    change (BitVec.ofInt 64 (((0xFFFFFFFFFFFFFFFF : UInt64).toNat / m.toNat : Nat) : Int)).toNat =
      ((0xFFFFFFFFFFFFFFFF : UInt64) / m).toNat
    rw [BitVec.ofInt_natCast, BitVec.toNat_ofNat, UInt64.toNat_div]
    exact Nat.mod_eq_of_lt (Nat.lt_of_le_of_lt (Nat.div_le_self _ _) (0xFFFFFFFFFFFFFFFF : UInt64).toBitVec.isLt)
  simp only [GooseInt.toInt, GooseInt.signed, hne, Bool.false_eq_true, ↓reduceIte, Bool.false_and]
  change Except.ok (GooseInt.ofIntWrap (Int.tdiv ((0xFFFFFFFFFFFFFFFF : UInt64).toNat : Int) (m.toNat : Int))) = _
  rw [ht, hw]

private theorem nat_cube_eq (a : Nat) : a ^ 3 = a * a * a := by
  rw [show (3 : Nat) = 2 + 1 from rfl, Nat.pow_succ, show (2 : Nat) = 1 + 1 from rfl,
    Nat.pow_succ, Nat.pow_one]

private theorem nat_cube_mono {a b : Nat} (h : a ≤ b) : a ^ 3 ≤ b ^ 3 := by
  rw [nat_cube_eq a, nat_cube_eq b]
  exact Nat.mul_le_mul (Nat.mul_le_mul h h) h

private def cbrtInv (val : UInt64) (s : Int64 × Int64 × Int64) : Prop :=
  1 ≤ s.1.toInt ∧
  s.2.1.toInt ≤ 2642245 ∧
  s.1.toInt ≤ s.2.1.toInt + 1 ∧
  1 ≤ s.2.2.toInt ∧
  s.2.2.toInt ≤ 2642245 ∧
  s.1.toInt - 1 ≤ s.2.2.toInt ∧
  s.2.2.toInt.toNat ^ 3 ≤ val.toNat ∧
  val.toNat < (s.2.1.toInt + 1).toNat ^ 3

private def cbrtPost (val : UInt64) (s : Int64 × Int64 × Int64) : Prop :=
  1 ≤ s.2.2.toInt ∧
  s.2.2.toInt ≤ 2642245 ∧
  s.2.2.toInt.toNat ^ 3 ≤ val.toNat ∧
  val.toNat < (s.2.2.toInt.toNat + 1) ^ 3

private def cbrtMeas (s : Int64 × Int64 × Int64) : Nat :=
  if s.1.toInt ≤ s.2.1.toInt then (s.2.1.toInt - s.1.toInt).toNat + 1 else 0

private def cbrtStep (val : UInt64) (_ : Unit) (s : Int64 × Int64 × Int64) :
    Res (ForInStep (Int64 × Int64 × Int64)) := do
  let low := s.1
  let high := s.2.1
  let ans := s.2.2
  if low <= high then
    let mid ← Hiss.div (low + high) 2
    let m : UInt64 := Hiss.cast mid
    let sq := m * m
    if (sq <= (← Hiss.div 0xFFFFFFFFFFFFFFFF m)) && ((sq * m) <= val) then
      pure (ForInStep.yield (mid + 1, high, mid))
    else
      pure (ForInStep.yield (low, mid - 1, ans))
  else
    pure (ForInStep.done (low, high, ans))

private theorem cbrtStep_spec (val : UInt64) (s : Int64 × Int64 × Int64)
    (hinv : cbrtInv val s) :
    ∃ r, cbrtStep val () s = .ok r ∧
      match r with
      | .yield s' => cbrtInv val s' ∧ cbrtMeas s' < cbrtMeas s
      | .done s' => cbrtPost val s' := by
  rcases s with ⟨low, high, ans⟩
  rcases hinv with ⟨hlo1, hhiM, hloh, hans1, hansM, hlans, hlo_cube, hhi_cube⟩
  dsimp only at hlo1 hhiM hloh hans1 hansM hlans hlo_cube hhi_cube
  unfold cbrtStep
  by_cases hcond : low ≤ high
  · have hle : low.toInt ≤ high.toInt := Int64.le_iff_toInt_le.mp hcond
    have h1_i : (1 : Int64).toInt = 1 := rfl
    have hsum : (low + high).toInt = low.toInt + high.toInt :=
      int64_add_toInt_small low high (by omega) (by omega)
    have hdiv2 := div_i64_two_ok (low + high) (by omega) (by omega)
    let mid : Int64 := Int64.ofNat ((low + high).toInt.toNat / 2)
    have hmid_val : mid.toInt = (low.toInt + high.toInt) / 2 := by
      rw [show mid.toInt = (Int64.ofNat ((low + high).toInt.toNat / 2)).toInt from rfl, hdiv2.2, hsum]
    have hmid_lo : low.toInt ≤ mid.toInt := by omega
    have hmid_hi : mid.toInt ≤ high.toInt := by omega
    let m : UInt64 := Hiss.cast mid
    have hm_n : m.toNat = mid.toInt.toNat := cast_i64_u64_toNat_small mid (by omega) (by omega)
    have hmax : (0xFFFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 64 - 1 := by decide
    have hm_max : m.toNat ≤ 2642245 := by omega
    have hsq_le : m.toNat * m.toNat ≤ 2642245 * 2642245 := Nat.mul_le_mul hm_max hm_max
    have hsq_lt : m.toNat * m.toNat < 2 ^ 64 := by
      have : 2642245 * 2642245 < 2 ^ 64 := by decide
      omega
    have hcube_le : m.toNat ^ 3 ≤ 2642245 ^ 3 := nat_cube_mono hm_max
    have hcube_max : 2642245 ^ 3 ≤ 2 ^ 64 - 1 := by decide
    have hsq_n : (m * m).toNat = m.toNat * m.toNat := by
      rw [UInt64.toNat_mul, Nat.mod_eq_of_lt hsq_lt]
    have hcub_n : (m * m * m).toNat = m.toNat ^ 3 := by
      rw [UInt64.toNat_mul, hsq_n, Nat.mod_eq_of_lt (by rw [← nat_cube_eq]; omega), ← nat_cube_eq]
    have hdivM := div_u64_max_ok m (by omega)
    have hfit_div : m * m ≤ 0xFFFFFFFFFFFFFFFF / m := by
      apply UInt64.le_iff_toNat_le.mpr
      rw [hsq_n, UInt64.toNat_div, hmax]
      exact (Nat.le_div_iff_mul_le (by omega)).mpr (by rw [← nat_cube_eq]; omega)
    have hbind :
        (do
          let mid' ← Hiss.div (low + high) 2
          let m' : UInt64 := Hiss.cast mid'
          let sq := m' * m'
          if (sq <= (← Hiss.div 0xFFFFFFFFFFFFFFFF m')) && ((sq * m') <= val) then
            pure (ForInStep.yield (mid' + 1, high, mid'))
          else
            pure (ForInStep.yield (low, mid' - 1, ans))) =
        .ok (if m * m * m ≤ val then ForInStep.yield (mid + 1, high, mid)
             else ForInStep.yield (low, mid - 1, ans)) := by
      rw [hdiv2.1]
      change (Hiss.div 0xFFFFFFFFFFFFFFFF m >>= fun a =>
        if (m * m <= a) && (m * m * m <= val) then
          pure (ForInStep.yield (mid + 1, high, mid))
        else
          pure (ForInStep.yield (low, mid - 1, ans))) = _
      rw [hdivM]
      simp only [bind, Except.bind, pure, Except.pure, hfit_div, decide_true, Bool.true_and]
      by_cases hcv : m * m * m ≤ val
      · simp only [hcv, decide_true, ↓reduceIte]
      · simp only [hcv, decide_false, Bool.false_eq_true, ↓reduceIte]
    simp only [hcond, ↓reduceIte]
    by_cases hcv : m * m * m ≤ val
    · refine ⟨ForInStep.yield (mid + 1, high, mid), ?_, ?_, ?_⟩
      · simpa [hcv] using hbind
      · have hmp1 : (mid + 1).toInt = mid.toInt + 1 :=
          int64_add_toInt_small mid 1 (by omega) (by omega)
        have hcv_n : mid.toInt.toNat ^ 3 ≤ val.toNat := by
          have := UInt64.le_iff_toNat_le.mp hcv
          rw [hcub_n, hm_n] at this
          exact this
        unfold cbrtInv
        dsimp only
        exact ⟨by omega, hhiM, by omega, by omega, by omega, by omega, hcv_n, hhi_cube⟩
      · have hmp1 : (mid + 1).toInt = mid.toInt + 1 :=
          int64_add_toInt_small mid 1 (by omega) (by omega)
        unfold cbrtMeas
        dsimp only
        by_cases hnxt : (mid + 1).toInt ≤ high.toInt
        · simp only [hnxt, hle, ↓reduceIte]; omega
        · simp only [hnxt, hle, ↓reduceIte]; omega
    · refine ⟨ForInStep.yield (low, mid - 1, ans), ?_, ?_, ?_⟩
      · simpa [hcv] using hbind
      · have hmm1 : (mid - 1).toInt = mid.toInt - 1 :=
          int64_sub_toInt_small mid 1 (by omega) (by omega)
        have hgt_n : val.toNat < mid.toInt.toNat ^ 3 := by
          have := UInt64.lt_iff_toNat_lt.mp (UInt64.not_le.mp hcv)
          rw [hcub_n, hm_n] at this
          exact this
        have hheq : ((mid - 1).toInt + 1).toNat = mid.toInt.toNat := by omega
        unfold cbrtInv
        dsimp only
        exact ⟨hlo1, by omega, by omega, hans1, hansM, hlans, hlo_cube, by rw [hheq]; exact hgt_n⟩
      · have hmm1 : (mid - 1).toInt = mid.toInt - 1 :=
          int64_sub_toInt_small mid 1 (by omega) (by omega)
        unfold cbrtMeas
        dsimp only
        by_cases hnxt : low.toInt ≤ (mid - 1).toInt
        · simp only [hnxt, hle, ↓reduceIte]; omega
        · simp only [hnxt, hle, ↓reduceIte]; omega
  · have hgt : high.toInt < low.toInt := Int64.lt_iff_toInt_lt.mp (Int64.not_le.mp hcond)
    refine ⟨ForInStep.done (low, high, ans), by simp [hcond, pure, Except.pure], ?_⟩
    have hle_a : (high.toInt + 1).toNat ≤ ans.toInt.toNat + 1 := by omega
    exact ⟨hans1, hansM, hlo_cube, Nat.lt_of_lt_of_le hhi_cube (nat_cube_mono hle_a)⟩

private theorem res_forIn_loop_ind {β : Type} (init : β)
    (f : Unit → β → Res (ForInStep β))
    (inv : β → Prop)
    (post : β → Prop)
    (meas : β → Nat)
    (hinit : inv init)
    (hstep : ∀ s, inv s → ∃ r, f () s = .ok r ∧
      match r with
      | .yield s' => inv s' ∧ meas s' < meas s
      | .done s' => post s') :
    ∃ out, Lean.Loop.forIn (m := Res) Lean.Loop.mk init f = .ok out ∧ post out := by
  let ps : Std.Do.PostShape := Std.Do.PostShape.except Hiss.Abort Std.Do.PostShape.pure
  let linv : Std.Do.WhileInvariant β β ps :=
    Std.Do.PostCond.noThrow fun
      | .inl s => Std.Do.SPred.pure (inv s)
      | .inr s => Std.Do.SPred.pure (post s)
  let lvar : Std.Do.WhileVariant β ps := fun s => ULift.up (meas s)
  have htrip :
      Std.Do.Triple (Lean.Loop.forIn (m := Res) Lean.Loop.mk init f)
        (Std.Do.SPred.pure (inv init))
        (Std.Do.PostCond.noThrow fun b => Std.Do.SPred.pure (post b)) := by
    apply Std.Do.Spec.forIn_loop (m := Res) (ps := ps) lvar linv
    intro b mb
    rw [Std.Do.Triple.iff]
    rintro ⟨hmb, hinv⟩
    obtain ⟨r, hfr, hmatch⟩ := hstep b hinv
    rw [hfr]
    dsimp only [linv, lvar, Std.Do.WhileInvariant, Std.Do.WhileVariant,
      Std.Do.PostCond.noThrow, Std.Do.wp, Std.Do.WP.wp]
    cases r with
    | yield s' =>
        have hmb' : meas b = mb := by simpa [lvar] using hmb.symm
        exact ⟨meas s', rfl, hmb' ▸ hmatch.2, hmatch.1⟩
    | done s' =>
        exact hmatch
  rw [Std.Do.Triple.iff] at htrip
  have hres := htrip hinit
  cases hrun : Lean.Loop.forIn (m := Res) Lean.Loop.mk init f with
  | ok out =>
      rw [hrun] at hres
      dsimp only [Std.Do.PostCond.noThrow, Std.Do.wp, Std.Do.WP.wp] at hres
      exact ⟨out, rfl, hres⟩
  | error e =>
      rw [hrun] at hres
      dsimp only [Std.Do.PostCond.noThrow, Std.Do.wp, Std.Do.WP.wp] at hres
      exact hres.elim

theorem int_cbrt_exact (val : UInt64) :
    ∃ r : UInt64, int_cbrt val = .ok r ∧
      r.toNat ≤ 2642245 ∧
      r.toNat ^ 3 ≤ val.toNat ∧
      val.toNat < (r.toNat + 1) ^ 3 := by
  by_cases hv : val > 0
  · have hpos : 1 ≤ val.toNat := UInt64.lt_iff_toNat_lt.mp hv
    have hlt64 : val.toNat < 2 ^ 64 := val.toBitVec.isLt
    have hhi0 : val.toNat < (2642245 + 1) ^ 3 := by
      have : 2 ^ 64 ≤ 2642246 ^ 3 := by decide
      omega
    let init : Int64 × Int64 × Int64 := (1, 2642245, 1)
    have hinit : cbrtInv val init := by
      have h1 : (1 : Int64).toInt = 1 := rfl
      have hM : (2642245 : Int64).toInt = 2642245 := by decide
      unfold cbrtInv
      dsimp only [init]
      rw [h1, hM]
      refine ⟨by omega, by omega, by omega, by omega, by omega, by omega, ?_, ?_⟩
      · change 1 ^ 3 ≤ val.toNat; omega
      · exact hhi0
    obtain ⟨out, hout, hpost⟩ :=
      res_forIn_loop_ind init (cbrtStep val)
        (cbrtInv val) (cbrtPost val) cbrtMeas hinit (fun s hs => by
          obtain ⟨r, hr, hm⟩ := cbrtStep_spec val s hs
          refine ⟨r, hr, ?_⟩
          cases r with
          | yield s' => exact hm
          | done s' => exact hm)
    obtain ⟨hans1, hansM, hcube_lo, hcube_hi⟩ := hpost
    dsimp only at hans1 hansM hcube_lo hcube_hi
    have hans_n : (Hiss.cast out.2.2 : UInt64).toNat = out.2.2.toInt.toNat :=
      cast_i64_u64_toNat_small out.2.2 (by omega) hansM
    refine ⟨Hiss.cast out.2.2, ?_, ?_, ?_, ?_⟩
    · unfold int_cbrt
      simp only [hv, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
      change (Lean.Loop.forIn (m := Res) Lean.Loop.mk init (cbrtStep val) >>=
        fun s => pure (Hiss.cast s.2.2 : UInt64)) = .ok (Hiss.cast out.2.2)
      rw [hout]
      rfl
    · rw [hans_n]; omega
    · rw [hans_n]; exact hcube_lo
    · rw [hans_n]; exact hcube_hi
  · have hzero : val = 0 := by
      have hle : val.toNat ≤ 0 := UInt64.le_iff_toNat_le.mp (UInt64.not_lt.mp hv)
      exact UInt64.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq (by change val.toNat = 0; omega))
    subst hzero
    exact ⟨0, rfl, by decide, by decide, by decide⟩

#guard int_cbrt 1 == .ok 1
#guard int_cbrt 7 == .ok 1
#guard int_cbrt 8 == .ok 2
#guard int_cbrt 26 == .ok 2
#guard int_cbrt 27 == .ok 3
#guard int_cbrt 18446724184312856124 == .ok 2642244
#guard int_cbrt 18446724184312856125 == .ok 2642245
#guard int_cbrt 0xFFFFFFFFFFFFFFFF == .ok 2642245

private theorem shr_u64_u64_toNat (a b : UInt64) :
    (Hiss.shr a b).toNat = a.toNat / 2 ^ (b.toNat % 64) := by
  have hsh : Hiss.shr a b = a >>> (UInt64.ofNat (b.toNat % 64)) := by
    simpa [Hiss.shr, ShiftCount.toIntCount] using Hiss.shr_u64_nat_eq a b.toNat
  rw [hsh]
  have hm : ((UInt64.ofNat (b.toNat % 64)).toBitVec % 64).toNat = b.toNat % 64 := by
    change ((b.toNat % 64) % 2 ^ 64) % 64 = b.toNat % 64
    omega
  change (a.toBitVec >>> ((UInt64.ofNat (b.toNat % 64)).toBitVec % 64)).toNat =
    a.toNat / 2 ^ (b.toNat % 64)
  rw [BitVec.ushiftRight_eq', hm, BitVec.toNat_ushiftRight, Nat.shiftRight_eq_div_pow]
  rfl

theorem calc_encoded_ack_delay_spec (recv now exp : UInt64) :
    (calc_encoded_ack_delay recv now exp).toNat =
      if now.toNat > 0 ∧ recv.toNat > 0 ∧ recv.toNat ≤ now.toNat then
        (now.toNat - recv.toNat) / 2 ^ (if exp.toNat ≤ 20 then exp.toNat else 3)
      else 0 := by
  unfold calc_encoded_ack_delay
  dsimp only [Id.run, pure, Pure.pure]
  by_cases hcond : now.toNat > 0 ∧ recv.toNat > 0 ∧ recv.toNat ≤ now.toNat
  · rcases hcond with ⟨hn, hr, hle⟩
    have hb : (((now > 0) && (recv > 0)) && (now >= recv)) = true := by
      simp only [Bool.and_eq_true, decide_eq_true_eq]
      exact ⟨⟨UInt64.lt_iff_toNat_lt.mpr hn, UInt64.lt_iff_toNat_lt.mpr hr⟩,
        UInt64.le_iff_toNat_le.mpr hle⟩
    have hsub : (now - recv).toNat = now.toNat - recv.toNat :=
      UInt64.toNat_sub_of_le now recv (UInt64.le_iff_toNat_le.mpr hle)
    simp only [hb, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hn, hr, hle, and_self]
    by_cases hexp : exp.toNat ≤ 20
    · have hbe : exp ≤ 20 := UInt64.le_iff_toNat_le.mpr (by change exp.toNat ≤ 20; exact hexp)
      have hmod : exp.toNat % 64 = exp.toNat := Nat.mod_eq_of_lt (by omega)
      simp only [hbe, hexp, ↓reduceIte]
      rw [shr_u64_u64_toNat, hsub, hmod]
    · have hbe : ¬(exp ≤ 20) := fun h => hexp (by
        have := UInt64.le_iff_toNat_le.mp h
        change exp.toNat ≤ 20 at this
        exact this)
      simp only [hbe, hexp, ↓reduceIte]
      rw [shr_u64_u64_toNat, hsub]
      rfl
  · have hb : (((now > 0) && (recv > 0)) && (now >= recv)) = false := by
      cases h : (((now > 0) && (recv > 0)) && (now >= recv))
      · rfl
      · exfalso
        apply hcond
        simp only [Bool.and_eq_true, decide_eq_true_eq] at h
        exact ⟨UInt64.lt_iff_toNat_lt.mp h.1.1, UInt64.lt_iff_toNat_lt.mp h.1.2,
          UInt64.le_iff_toNat_le.mp h.2⟩
    simp only [hb, Bool.not_false, ↓reduceIte, hcond]
    rfl

theorem calc_encoded_ack_delay_zero_on_now_zero (recv exp : UInt64) :
    calc_encoded_ack_delay recv 0 exp = 0 := by
  apply UInt64.eq_of_toBitVec_eq
  apply BitVec.eq_of_toNat_eq
  change (calc_encoded_ack_delay recv 0 exp).toNat = 0
  rw [calc_encoded_ack_delay_spec]
  simp

theorem calc_encoded_ack_delay_zero_on_recv_zero (now exp : UInt64) :
    calc_encoded_ack_delay 0 now exp = 0 := by
  apply UInt64.eq_of_toBitVec_eq
  apply BitVec.eq_of_toNat_eq
  change (calc_encoded_ack_delay 0 now exp).toNat = 0
  rw [calc_encoded_ack_delay_spec]
  simp

theorem calc_encoded_ack_delay_zero_on_skew (recv now exp : UInt64) (h : now < recv) :
    calc_encoded_ack_delay recv now exp = 0 := by
  unfold calc_encoded_ack_delay
  dsimp only [Id.run, pure, Pure.pure]
  have hnot : ¬(((now > 0) && (recv > 0)) && (now >= recv)) = true := by
    simp only [Bool.and_eq_true, decide_eq_true_eq]
    intro ⟨_, hge⟩
    exact absurd h (UInt64.not_lt.mpr hge)
  simp [hnot]

theorem calc_encoded_ack_delay_invalid_exp_fallback (recv now exp : UInt64) (hexp : exp > 20) :
    calc_encoded_ack_delay recv now exp = calc_encoded_ack_delay recv now 3 := by
  have hgt : exp.toNat > 20 := UInt64.lt_iff_toNat_lt.mp hexp
  have hnot : ¬(exp.toNat ≤ 20) := by omega
  have h3 : (3 : UInt64).toNat ≤ 20 := by decide
  apply UInt64.eq_of_toBitVec_eq
  apply BitVec.eq_of_toNat_eq
  change (calc_encoded_ack_delay recv now exp).toNat = (calc_encoded_ack_delay recv now 3).toNat
  rw [calc_encoded_ack_delay_spec, calc_encoded_ack_delay_spec]
  simp only [hnot, h3, ↓reduceIte]
  rfl

theorem calc_encoded_ack_delay_le_elapsed (recv now exp : UInt64) :
    (calc_encoded_ack_delay recv now exp).toNat ≤ now.toNat - recv.toNat := by
  rw [calc_encoded_ack_delay_spec]
  split
  · exact Nat.div_le_self _ _
  · exact Nat.zero_le _

theorem calc_encoded_ack_delay_monotone_now (recv now1 now2 exp : UInt64) (hle : now1 ≤ now2) :
    calc_encoded_ack_delay recv now1 exp ≤ calc_encoded_ack_delay recv now2 exp := by
  apply UInt64.le_iff_toNat_le.mpr
  rw [calc_encoded_ack_delay_spec, calc_encoded_ack_delay_spec]
  have hle_n : now1.toNat ≤ now2.toNat := UInt64.le_iff_toNat_le.mp hle
  by_cases h1 : now1.toNat > 0 ∧ recv.toNat > 0 ∧ recv.toNat ≤ now1.toNat
  · have h2 : now2.toNat > 0 ∧ recv.toNat > 0 ∧ recv.toNat ≤ now2.toNat :=
      ⟨by omega, h1.2.1, by omega⟩
    simp only [h1, h2]
    exact Nat.div_le_div_right (by omega)
  · simp only [h1, ↓reduceIte]
    exact Nat.zero_le _

theorem is_server_stream_iff (id : UInt64) :
    is_server_stream id = true ↔ (id &&& 0x01) ≠ 0 := by
  unfold is_server_stream
  dsimp only [Id.run, pure, Pure.pure]
  exact bne_iff_ne

theorem is_bidi_stream_iff (id : UInt64) :
    is_bidi_stream id = true ↔ (id &&& 0x02) = 0 := by
  unfold is_bidi_stream
  dsimp only [Id.run, pure, Pure.pure]
  exact beq_iff_eq

theorem is_uni_stream_iff (id : UInt64) :
    is_uni_stream id = true ↔ (id &&& 0x02) ≠ 0 := by
  unfold is_uni_stream
  dsimp only [Id.run, pure, Pure.pure]
  exact bne_iff_ne

theorem quic_stream_partitions (id : UInt64) :
    is_client_stream id = !is_server_stream id ∧
    is_bidi_stream id = !is_uni_stream id := by
  unfold is_client_stream is_server_stream is_bidi_stream is_uni_stream
  dsimp only [Id.run, pure, Pure.pure]
  simp only [bne, Bool.not_not]
  exact ⟨trivial, trivial⟩

theorem quic_stream_role_disjoint (id : UInt64) :
    ¬(is_client_stream id = true ∧ is_server_stream id = true) ∧
    ¬(is_bidi_stream id = true ∧ is_uni_stream id = true) := by
  have ⟨hp1, hp2⟩ := quic_stream_partitions id
  constructor
  · rintro ⟨hc, hs⟩; rw [hp1, hs] at hc; cases hc
  · rintro ⟨hb, hu⟩; rw [hp2, hu] at hb; cases hb

theorem quic_stream_four_way_partition (id : UInt64) :
    (id &&& 0x03 = 0 ∧ is_client_stream id = true ∧ is_bidi_stream id = true) ∨
    (id &&& 0x03 = 1 ∧ is_server_stream id = true ∧ is_bidi_stream id = true) ∨
    (id &&& 0x03 = 2 ∧ is_client_stream id = true ∧ is_uni_stream id = true) ∨
    (id &&& 0x03 = 3 ∧ is_server_stream id = true ∧ is_uni_stream id = true) := by
  have hb0_eq : id &&& 0x01 = (id &&& 0x03) &&& 0x01 := by
    apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i _
    have hm : ((0x03 : UInt64).toBitVec &&& (0x01 : UInt64).toBitVec).getLsbD i =
        (0x01 : UInt64).toBitVec.getLsbD i := by
      rw [show (0x03 : UInt64).toBitVec &&& (0x01 : UInt64).toBitVec = (0x01 : UInt64).toBitVec
        from by decide]
    simp only [UInt64.toBitVec_and, BitVec.getLsbD_and] at hm ⊢
    rw [Bool.and_assoc, hm]
  have hb1_eq : id &&& 0x02 = (id &&& 0x03) &&& 0x02 := by
    apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i _
    have hm : ((0x03 : UInt64).toBitVec &&& (0x02 : UInt64).toBitVec).getLsbD i =
        (0x02 : UInt64).toBitVec.getLsbD i := by
      rw [show (0x03 : UInt64).toBitVec &&& (0x02 : UInt64).toBitVec = (0x02 : UInt64).toBitVec
        from by decide]
    simp only [UInt64.toBitVec_and, BitVec.getLsbD_and] at hm ⊢
    rw [Bool.and_assoc, hm]
  have hlow : (id &&& 0x03).toNat = id.toNat % 4 := by
    rw [UInt64.toNat_and, show (0x03 : UInt64).toNat = 2 ^ 2 - 1 from rfl,
      Nat.and_two_pow_sub_one_eq_mod id.toNat 2]
  have hcases : id &&& 0x03 = 0 ∨ id &&& 0x03 = 1 ∨ id &&& 0x03 = 2 ∨ id &&& 0x03 = 3 := by
    have hm : id.toNat % 4 = 0 ∨ id.toNat % 4 = 1 ∨ id.toNat % 4 = 2 ∨ id.toNat % 4 = 3 := by omega
    rcases hm with h | h | h | h
    · left
      exact UInt64.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq (by change (id &&& 0x03).toNat = 0; omega))
    · right; left
      exact UInt64.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq (by change (id &&& 0x03).toNat = 1; omega))
    · right; right; left
      exact UInt64.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq (by change (id &&& 0x03).toNat = 2; omega))
    · right; right; right
      exact UInt64.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq (by change (id &&& 0x03).toNat = 3; omega))
  unfold is_client_stream is_server_stream is_bidi_stream is_uni_stream
  dsimp only [Id.run, pure, Pure.pure]
  rcases hcases with h | h | h | h
  · left; rw [hb0_eq, hb1_eq, h]; decide
  · right; left; rw [hb0_eq, hb1_eq, h]; decide
  · right; right; left; rw [hb0_eq, hb1_eq, h]; decide
  · right; right; right; rw [hb0_eq, hb1_eq, h]; decide

-- ---- Security: SSRF IPv4, cloud metadata & proxy port classifiers ----------

theorem forbidden_proxy_ports_exact (p : UInt16) :
    is_forbidden_proxy_port p = true ↔ p = 0 ∨ p = 25 ∨ p = 445 ∨ p = 465 ∨ p = 587 := by
  unfold is_forbidden_proxy_port
  dsimp only [Id.run, pure, Pure.pure]
  simp only [Bool.or_eq_true, beq_iff_eq, or_assoc]

theorem udp_amplification_ports_exact (p : UInt16) :
    is_udp_amplification_port p = true ↔
      p = 17 ∨ p = 19 ∨ p = 111 ∨ p = 123 ∨ p = 137 ∨
      p = 161 ∨ p = 389 ∨ p = 1900 ∨ p = 5353 ∨ p = 11211 := by
  unfold is_udp_amplification_port
  dsimp only [Id.run, pure, Pure.pure]
  simp only [Bool.or_eq_true, beq_iff_eq, or_assoc]

theorem forbidden_proxy_ports_disjoint_udp_amp (p : UInt16) :
    ¬(is_forbidden_proxy_port p = true ∧ is_udp_amplification_port p = true) := by
  rintro ⟨hf, hu⟩
  have hf' := (forbidden_proxy_ports_exact p).mp hf
  rcases hf' with rfl | rfl | rfl | rfl | rfl <;>
    exact absurd hu (by decide)

theorem private_ipv4_blocks_rfc1918_loopback_linklocal_cgnat (o0 o1 : Int32)
    (h : o0 = 0 ∨ o0 = 10 ∨ o0 = 127 ∨ (o0 = 169 ∧ o1 = 254) ∨
         (o0 = 172 ∧ 16 ≤ o1 ∧ o1 ≤ 31) ∨ (o0 = 192 ∧ o1 = 168) ∨
         (o0 = 198 ∧ (o1 = 18 ∨ o1 = 19)) ∨ (o0 = 100 ∧ 64 ≤ o1 ∧ o1 ≤ 127) ∨
         o0 ≥ 224) :
    is_private_ipv4_octets o0 o1 = true := by
  unfold is_private_ipv4_octets
  dsimp only [Id.run, pure, Pure.pure]
  rcases h with rfl | rfl | rfl | ⟨rfl, rfl⟩ | ⟨rfl, h1, h2⟩ | ⟨rfl, rfl⟩ |
    ⟨rfl, rfl | rfl⟩ | ⟨rfl, h1, h2⟩ | hge <;> simp_all

theorem private_ipv4_octets_iff (o0 o1 : Int32) :
    is_private_ipv4_octets o0 o1 = true ↔
      o0 = 0 ∨ o0 = 10 ∨ o0 = 127 ∨ (o0 = 169 ∧ o1 = 254) ∨
      (o0 = 172 ∧ 16 ≤ o1 ∧ o1 ≤ 31) ∨ (o0 = 192 ∧ o1 = 168) ∨
      (o0 = 198 ∧ (o1 = 18 ∨ o1 = 19)) ∨ (o0 = 100 ∧ 64 ≤ o1 ∧ o1 ≤ 127) ∨
      o0 ≥ 224 := by
  constructor
  · intro h
    unfold is_private_ipv4_octets at h
    dsimp only [Id.run, pure, Pure.pure] at h
    by_cases h0 : o0 = 0
    · exact Or.inl h0
    by_cases h10 : o0 = 10
    · exact Or.inr (Or.inl h10)
    by_cases h127 : o0 = 127
    · exact Or.inr (Or.inr (Or.inl h127))
    by_cases h169 : o0 = 169 ∧ o1 = 254
    · exact Or.inr (Or.inr (Or.inr (Or.inl h169)))
    by_cases h172 : o0 = 172 ∧ 16 ≤ o1 ∧ o1 ≤ 31
    · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inl h172))))
    by_cases h192 : o0 = 192 ∧ o1 = 168
    · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl h192)))))
    by_cases h198 : o0 = 198 ∧ (o1 = 18 ∨ o1 = 19)
    · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl h198))))))
    by_cases h100 : o0 = 100 ∧ 64 ≤ o1 ∧ o1 ≤ 127
    · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl h100)))))))
    by_cases h224 : o0 ≥ 224
    · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr h224)))))))
    have hb0 : (o0 == 0) = false := beq_false_of_ne h0
    have hb10 : (o0 == 10) = false := beq_false_of_ne h10
    have hb127 : (o0 == 127) = false := beq_false_of_ne h127
    have hb169 : ((o0 == 169) && (o1 == 254)) = false := by
      cases hc : ((o0 == 169) && (o1 == 254))
      · rfl
      · exfalso; apply h169; simpa [Bool.and_eq_true, beq_iff_eq] using hc
    have hb172 : ((o0 == 172) && ((o1 >= 16) && (o1 <= 31))) = false := by
      cases hc : ((o0 == 172) && ((o1 >= 16) && (o1 <= 31)))
      · rfl
      · exfalso; apply h172
        simpa [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] using hc
    have hb192 : ((o0 == 192) && (o1 == 168)) = false := by
      cases hc : ((o0 == 192) && (o1 == 168))
      · rfl
      · exfalso; apply h192; simpa [Bool.and_eq_true, beq_iff_eq] using hc
    have hb198 : ((o0 == 198) && ((o1 == 18) || (o1 == 19))) = false := by
      cases hc : ((o0 == 198) && ((o1 == 18) || (o1 == 19)))
      · rfl
      · exfalso; apply h198
        simpa [Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq] using hc
    have hb100 : ((o0 == 100) && ((o1 >= 64) && (o1 <= 127))) = false := by
      cases hc : ((o0 == 100) && ((o1 >= 64) && (o1 <= 127)))
      · rfl
      · exfalso; apply h100
        simpa [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] using hc
    simp only [hb0, hb10, hb127, hb169, hb172, hb192, hb198, hb100, h224,
      Bool.false_eq_true, ↓reduceIte] at h
  · exact private_ipv4_blocks_rfc1918_loopback_linklocal_cgnat o0 o1

theorem private_ipv4_4octets_extends_2octets (o0 o1 o2 o3 : Int32)
    (h : is_private_ipv4_octets o0 o1 = true) :
    is_private_ipv4_4octets o0 o1 o2 o3 = true := by
  simp [is_private_ipv4_4octets, h, Id.run, pure, Pure.pure]

theorem private_ipv4_4octets_iff (o0 o1 o2 o3 : Int32) :
    is_private_ipv4_4octets o0 o1 o2 o3 = true ↔
      is_private_ipv4_octets o0 o1 = true ∨
      (o0 = 192 ∧ o1 = 0 ∧ (o2 = 0 ∨ o2 = 2)) ∨
      (o0 = 192 ∧ o1 = 88 ∧ o2 = 99) ∨
      (o0 = 198 ∧ o1 = 51 ∧ o2 = 100) ∨
      (o0 = 203 ∧ o1 = 0 ∧ o2 = 113) := by
  unfold is_private_ipv4_4octets
  dsimp only [Id.run, pure, Pure.pure]
  by_cases hp : is_private_ipv4_octets o0 o1 = true
  · simp [hp]
  · simp only [hp, Bool.false_eq_true, ↓reduceIte, false_or]
    by_cases h1 : o0 = 192 ∧ o1 = 0 ∧ o2 = 0
    · rcases h1 with ⟨rfl, rfl, rfl⟩
      exact ⟨fun _ => Or.inl ⟨rfl, rfl, Or.inl rfl⟩, fun _ => by decide⟩
    by_cases h2 : o0 = 192 ∧ o1 = 0 ∧ o2 = 2
    · rcases h2 with ⟨rfl, rfl, rfl⟩
      exact ⟨fun _ => Or.inl ⟨rfl, rfl, Or.inr rfl⟩, fun _ => by decide⟩
    by_cases h3 : o0 = 192 ∧ o1 = 88 ∧ o2 = 99
    · rcases h3 with ⟨rfl, rfl, rfl⟩
      exact ⟨fun _ => Or.inr (Or.inl ⟨rfl, rfl, rfl⟩), fun _ => by decide⟩
    by_cases h4 : o0 = 198 ∧ o1 = 51 ∧ o2 = 100
    · rcases h4 with ⟨rfl, rfl, rfl⟩
      exact ⟨fun _ => Or.inr (Or.inr (Or.inl ⟨rfl, rfl, rfl⟩)), fun _ => by decide⟩
    by_cases h5 : o0 = 203 ∧ o1 = 0 ∧ o2 = 113
    · rcases h5 with ⟨rfl, rfl, rfl⟩
      exact ⟨fun _ => Or.inr (Or.inr (Or.inr ⟨rfl, rfl, rfl⟩)), fun _ => by decide⟩
    have hb1 : (((o0 == 192) && (o1 == 0)) && (o2 == 0)) = false := by
      cases hc : (((o0 == 192) && (o1 == 0)) && (o2 == 0))
      · rfl
      · exfalso; apply h1
        simp only [Bool.and_eq_true, beq_iff_eq] at hc; exact ⟨hc.1.1, hc.1.2, hc.2⟩
    have hb2 : (((o0 == 192) && (o1 == 0)) && (o2 == 2)) = false := by
      cases hc : (((o0 == 192) && (o1 == 0)) && (o2 == 2))
      · rfl
      · exfalso; apply h2
        simp only [Bool.and_eq_true, beq_iff_eq] at hc; exact ⟨hc.1.1, hc.1.2, hc.2⟩
    have hb3 : (((o0 == 192) && (o1 == 88)) && (o2 == 99)) = false := by
      cases hc : (((o0 == 192) && (o1 == 88)) && (o2 == 99))
      · rfl
      · exfalso; apply h3
        simp only [Bool.and_eq_true, beq_iff_eq] at hc; exact ⟨hc.1.1, hc.1.2, hc.2⟩
    have hb4 : (((o0 == 198) && (o1 == 51)) && (o2 == 100)) = false := by
      cases hc : (((o0 == 198) && (o1 == 51)) && (o2 == 100))
      · rfl
      · exfalso; apply h4
        simp only [Bool.and_eq_true, beq_iff_eq] at hc; exact ⟨hc.1.1, hc.1.2, hc.2⟩
    have hb5 : (((o0 == 203) && (o1 == 0)) && (o2 == 113)) = false := by
      cases hc : (((o0 == 203) && (o1 == 0)) && (o2 == 113))
      · rfl
      · exfalso; apply h5
        simp only [Bool.and_eq_true, beq_iff_eq] at hc; exact ⟨hc.1.1, hc.1.2, hc.2⟩
    simp only [hb1, hb2, hb3, hb4, hb5, Bool.false_eq_true, ↓reduceIte, false_iff]
    rintro (⟨a, b, c | c⟩ | c | c | c)
    · exact h1 ⟨a, b, c⟩
    · exact h2 ⟨a, b, c⟩
    · exact h3 c
    · exact h4 c
    · exact h5 c

theorem cloud_metadata_or_reserved_ipv4_iff (o0 o1 o2 o3 : Int32) :
    is_cloud_metadata_or_reserved_ipv4_4octets o0 o1 o2 o3 = true ↔
      o0 = 0 ∨ (o0 = 169 ∧ o1 = 254) ∨
      (o0 = 100 ∧ o1 = 100 ∧ o2 = 100 ∧ o3 = 200) ∨ o0 ≥ 224 := by
  unfold is_cloud_metadata_or_reserved_ipv4_4octets
  dsimp only [Id.run, pure, Pure.pure]
  simp only [Bool.or_eq_true, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq,
    and_assoc, or_assoc]

theorem cloud_metadata_ipv4_implies_private (o0 o1 o2 o3 : Int32)
    (h : is_cloud_metadata_or_reserved_ipv4_4octets o0 o1 o2 o3 = true) :
    is_private_ipv4_4octets o0 o1 o2 o3 = true := by
  apply private_ipv4_4octets_extends_2octets
  unfold is_cloud_metadata_or_reserved_ipv4_4octets at h
  dsimp only [Id.run, pure, Pure.pure] at h
  simp only [Bool.or_eq_true, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at h
  apply private_ipv4_blocks_rfc1918_loopback_linklocal_cgnat
  rcases h with ((h0 | ⟨h169, h254⟩) | ⟨⟨⟨h100, h100'⟩, _⟩, _⟩) | hge
  · exact Or.inl h0
  · exact Or.inr (Or.inr (Or.inr (Or.inl ⟨h169, h254⟩)))
  · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl
      ⟨h100, by rw [h100']; decide, by rw [h100']; decide⟩)))))))
  · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr hge)))))))

#guard is_cloud_metadata_or_reserved_ipv4_4octets 169 254 169 254 == true
#guard is_cloud_metadata_or_reserved_ipv4_4octets 100 100 100 200 == true
#guard is_private_ipv4_4octets 192 0 2 1 == true
#guard is_private_ipv4_4octets 198 51 100 7 == true
#guard is_private_ipv4_4octets 203 0 113 42 == true
#guard is_private_ipv4_4octets 8 8 8 8 == false

theorem invalid_ipv4_octet_state_spec (len : Int64) (fz : Bool) (val : Int64) :
    is_invalid_ipv4_octet_state len fz val = true ↔
      len = 0 ∨ (len > 1 ∧ fz = true) ∨ len > 3 ∨ val > 255 := by
  unfold is_invalid_ipv4_octet_state
  dsimp only [Id.run, pure, Pure.pure]
  simp only [Bool.or_eq_true, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq, or_assoc]

theorem valid_ipv4_octet_state_bounds (len : Int64) (fz : Bool) (val : Int64)
    (h : is_invalid_ipv4_octet_state len fz val = false) :
    len ≠ 0 ∧ len ≤ 3 ∧ val ≤ 255 ∧ (fz = true → len ≤ 1) := by
  have hn : ¬(len = 0 ∨ (len > 1 ∧ fz = true) ∨ len > 3 ∨ val > 255) := by
    intro hbad
    have ht := (invalid_ipv4_octet_state_spec len fz val).mpr hbad
    rw [h] at ht
    cases ht
  refine ⟨fun e => hn (Or.inl e),
    Int64.not_lt.mp (fun hgt => hn (Or.inr (Or.inr (Or.inl hgt)))),
    Int64.not_lt.mp (fun hgt => hn (Or.inr (Or.inr (Or.inr hgt)))),
    fun hfz => Int64.not_lt.mp (fun hgt => hn (Or.inr (Or.inl ⟨hgt, hfz⟩)))⟩

private theorem bool_forIn_all_zero (xs : List UInt8) :
    (Id.run do
      for b in xs do
        if b != 0 then
          return false
      return true) = true ↔ ∀ b ∈ xs, b = 0 := by
  induction xs with
  | nil => simp [Id.run, List.forIn_nil, bind, pure, Pure.pure]
  | cons x xs ih =>
    by_cases hzero : x = 0
    · have hx : (x != 0) = false := by rw [hzero]; rfl
      have hlhs :
          (Id.run do
            for b in x :: xs do
              if b != 0 then
                return false
            return true) =
          (Id.run do
            for b in xs do
              if b != 0 then
                return false
            return true) := by
        simp only [Id.run, List.forIn_cons, hx, Bool.false_eq_true, ↓reduceIte,
          bind, pure, Pure.pure]
      rw [hlhs, ih]
      constructor
      · intro h b hb
        rcases List.mem_cons.mp hb with rfl | hb'
        · exact hzero
        · exact h b hb'
      · intro h b hb
        exact h b (List.mem_cons_of_mem _ hb)
    · have hx : (x != 0) = true := bne_iff_ne.mpr hzero
      simp only [Id.run, List.forIn_cons, hx, ↓reduceIte, bind, pure, Pure.pure,
        Bool.false_eq_true, false_iff]
      intro hall
      exact hzero (hall x List.mem_cons_self)

theorem ipv6_octs_all_zero_iff (slice : Array UInt8) :
    ipv6_octs_all_zero slice = true ↔ ∀ b ∈ slice, b = 0 := by
  unfold ipv6_octs_all_zero
  simp only [Id.run]
  rw [← Array.forIn_toList (m := Id)]
  have hiff := bool_forIn_all_zero slice.toList
  change (Id.run do
    for b in slice.toList do
      if b != 0 then
        return false
    return true) = true ↔ _
  rw [hiff]
  constructor
  · intro h b hb; exact h b (by simpa using hb)
  · intro h b hb; exact h b (by simpa using hb)

theorem octets_all_zero_iff (slice : Array UInt8) :
    octets_all_zero slice = true ↔ ∀ b ∈ slice, b = 0 := by
  unfold octets_all_zero
  simp only [Id.run]
  rw [← Array.forIn_toList (m := Id)]
  have hiff := bool_forIn_all_zero slice.toList
  change (Id.run do
    for b in slice.toList do
      if b != 0 then
        return false
    return true) = true ↔ _
  rw [hiff]
  constructor
  · intro h b hb; exact h b (by simpa using hb)
  · intro h b hb; exact h b (by simpa using hb)

theorem octets_all_zero_eq_ipv6_octs_all_zero (slice : Array UInt8) :
    octets_all_zero slice = ipv6_octs_all_zero slice := rfl

-- ---- HTTP Cache Freshness (RFC 9111 Section 4.2.3) -------------------------

theorem new_cache_timestamps_spec (req resp now : Int64) :
    let ts := new_cache_timestamps req resp now
    ts.request_sec = req ∧ ts.response_sec = resp ∧ ts.now_sec = now ∧
    ts.has_monotonic = false ∧ ts.clock_available = true := by
  simp [new_cache_timestamps, Id.run, pure, Pure.pure]

theorem with_monotonic_sets_flag (ts : CacheTimestamps) (r p n : UInt64) :
    let u := with_monotonic ts r p n
    u.has_monotonic = true ∧ u.request_mono_ns = r ∧ u.response_mono_ns = p ∧
    u.now_mono_ns = n ∧ u.request_sec = ts.request_sec ∧
    u.response_sec = ts.response_sec ∧ u.now_sec = ts.now_sec := by
  simp [with_monotonic, Id.run, pure, Pure.pure]

-- `compute_apparent_age` was fixed in commit 36fe5f0b to call `core::sub_sat_i64`
-- (and `http/cache/internal.goose` was fixed in commit 57f91940 to call
-- `core::sub_sat_i64` / `core::mul_sat_i64`). Because `hiss` 0.3.1 does not
-- resolve `core::sub_sat_i64` through `import core;`, `compute_apparent_age`
-- is skipped during model generation, matching `compute_response_delay` and
-- `compute_resident_time`. Exact saturation of `core::sub_sat_i64` is proved
-- universally in `WingVerify.CoreArithmetic.sub_sat_i64_no_overflow`.

end WingVerify.QuicHttpSec

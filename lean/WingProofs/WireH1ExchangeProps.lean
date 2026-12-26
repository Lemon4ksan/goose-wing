-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import Hiss
import WingProofs.Gen.WireH1Exchange

namespace WingProofs.WireH1ExchangeProps

open WingProofs.Gen.WireH1Exchange

theorem parse_h1_status_code_range (s : Array UInt8) :
    let sc := parse_h1_status_code s
    sc = 0 ∨ (100 ≤ sc.toInt ∧ sc.toInt ≤ 599) := by
  unfold parse_h1_status_code
  simp only [Id.run, pure, Pure.pure]
  cases hlen : !(Hiss.len s == 3)
  · simp only [Bool.false_eq_true, ite_false]
    generalize parse_u32_dec s = res
    cases hok : !(((res.2 && (res.1 >= 100)) && (res.1 <= 599)))
    · simp only [Bool.false_eq_true, ite_false]
      right
      have hge : 100 ≤ res.1.toNat := by
        cases h1 : decide (res.1 ≥ 100)
        · simp [h1] at hok
        · have h := UInt32.le_iff_toNat_le.mp (of_decide_eq_true h1)
          have h100 : (100 : UInt32).toNat = 100 := rfl
          rw [h100] at h; exact h
      have hle : res.1.toNat ≤ 599 := by
        cases h2 : decide (res.1 ≤ 599)
        · simp [h2] at hok
        · have h := UInt32.le_iff_toNat_le.mp (of_decide_eq_true h2)
          have h599 : (599 : UInt32).toNat = 599 := rfl
          rw [h599] at h; exact h
      have hcast : (Hiss.cast res.1 : Int32).toInt = (res.1.toNat : Int) := by
        rw [Hiss.cast_u32_i32_eq, Int32.toInt, BitVec.toInt_eq_toNat_bmod]
        change Int.bmod (res.1.toNat : Int) (2 ^ 32) = (res.1.toNat : Int)
        rw [Int.bmod_eq_of_le (by omega) (by omega)]
      rw [hcast]
      exact ⟨by omega, by omega⟩
    · simp
  · simp

theorem parse_h1_status_code_wrong_len_zero (s : Array UInt8)
    (hlen : s.size ≠ 3) (hsmall : s.size < 2 ^ 63) :
    parse_h1_status_code s = 0 := by
  unfold parse_h1_status_code
  have hne : (Hiss.len s == 3) = false := by
    apply beq_false_of_ne
    intro heq
    have := congrArg Int64.toInt heq
    rw [Hiss.int64_len_toInt s hsmall] at this
    have h3 : (3 : Int64).toInt = 3 := rfl
    rw [h3] at this; omega
  simp [Id.run, pure, Pure.pure, hne]

theorem parse_h1_status_code_vectors :
    parse_h1_status_code #[50, 48, 48] = 200 ∧
    parse_h1_status_code #[49, 48, 48] = 100 ∧
    parse_h1_status_code #[53, 57, 57] = 599 ∧
    parse_h1_status_code #[48, 57, 57] = 0 ∧
    parse_h1_status_code #[54, 48, 48] = 0 ∧
    parse_h1_status_code #[50, 48, 97] = 0 := by
  decide

private theorem forIn_list_bool_guard {α : Type} (xs : List α) (P : α → Bool) :
    ForIn.forIn (m := Id) xs ((none : Option Bool), ()) (fun b _ =>
      if !P b then pure (ForInStep.done (some false, ()))
      else pure (ForInStep.yield (none, ()))) =
    pure (if xs.all P then none else some false, ()) := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    cases hpx : P x
    · simp only [List.forIn_cons, List.all_cons, hpx, Bool.not_false, ite_true, Bool.false_and]
      rfl
    · simp only [List.forIn_cons, List.all_cons, hpx, Bool.not_true, Bool.false_eq_true, ite_false,
        Bool.true_and]
      exact ih

theorem is_valid_h1_reason_phrase_iff (reason : Array UInt8) :
    is_valid_h1_reason_phrase reason = true ↔
      reason.toList.all (fun b => ((b == 9) || (b == 32)) || ((b >= 0x21) && (b != 0x7F))) = true := by
  unfold is_valid_h1_reason_phrase
  rw [← Array.forIn_toList, forIn_list_bool_guard]
  cases reason.toList.all _ <;> simp [Id.run, pure, Pure.pure, Bind.bind]

theorem is_valid_h1_reason_phrase_rejects_crlf_nul_del (reason : Array UInt8) (b : UInt8)
    (hmem : b ∈ reason.toList) (hbad : b = 13 ∨ b = 10 ∨ b = 0 ∨ b = 0x7F) :
    is_valid_h1_reason_phrase reason = false := by
  cases h : is_valid_h1_reason_phrase reason
  · rfl
  · exfalso
    have hall := (is_valid_h1_reason_phrase_iff reason).mp h
    have hb := List.all_eq_true.mp hall b hmem
    rcases hbad with rfl | rfl | rfl | rfl <;> cases hb

theorem resolve_max_body_bytes_positive (n : UInt64) :
    resolve_max_body_bytes n > 0 := by
  unfold resolve_max_body_bytes DEFAULT_MAX_RESPONSE_BODY_BYTES
  simp only [Id.run, pure, Pure.pure]
  split
  · assumption
  · decide

theorem resolve_max_body_bytes_zero_default :
    resolve_max_body_bytes 0 = DEFAULT_MAX_RESPONSE_BODY_BYTES := by
  decide

theorem resolve_peer_keep_alive_budget_zero_max_reqs
    (hints : KeepAliveHints) (use_count : Int64) (cfg : ExchangeTimeouts)
    (hh : hints.has_max_reqs = true) (hz : hints.max_reqs = 0) :
    resolve_peer_keep_alive_budget hints use_count cfg = (0, false) := by
  unfold resolve_peer_keep_alive_budget
  simp [Id.run, pure, Pure.pure, hh, hz]

theorem resolve_peer_keep_alive_budget_ok_iff_pos
    (hints : KeepAliveHints) (use_count : Int64) (cfg : ExchangeTimeouts) :
    let r := resolve_peer_keep_alive_budget hints use_count cfg
    r.2 = true ↔ r.1 > 0 := by
  unfold resolve_peer_keep_alive_budget
  simp only [Id.run, pure, Pure.pure]
  generalize sub_sat_i64
    (Hiss.cast (Hiss.min (mul_sat_u64 hints.timeout_sec 1000000000) 9223372036854775807) : Int64)
    (Hiss.max cfg.keep_alive_threshold_margin_ns 0) = adj
  cases hints.has_max_reqs
  · simp only [Bool.false_eq_true, ite_false]
    cases hints.has_timeout
    · simp only [Bool.not_false, ite_true, decide_eq_true_eq]
    · simp only [Bool.not_true, Bool.false_eq_true, ite_false]
      by_cases hadj : adj > 0
      · simp only [hadj, decide_true, Bool.not_true, Bool.false_eq_true, ite_false, decide_eq_true_eq]
      · simp only [hadj, decide_false, Bool.not_false, ite_true]; decide
  · simp only [ite_true]
    cases ((hints.max_reqs == 0) || ((use_count >= 0) && ((Hiss.cast use_count : UInt64) >= hints.max_reqs)))
    · simp only [Bool.false_eq_true, ite_false]
      cases hints.has_timeout
      · simp only [Bool.not_false, ite_true, decide_eq_true_eq]
      · simp only [Bool.not_true, Bool.false_eq_true, ite_false]
        by_cases hadj : adj > 0
        · simp only [hadj, decide_true, Bool.not_true, Bool.false_eq_true, ite_false, decide_eq_true_eq]
        · simp only [hadj, decide_false, Bool.not_false, ite_true]; decide
    · simp only [ite_true]; decide

private theorem max_i64_zero_nonneg (a : Int64) : 0 ≤ (Hiss.max a 0).toInt := by
  unfold Hiss.max
  by_cases h : a < 0
  · simp only [h, ite_true]; decide
  · simp only [h, ite_false]
    have := mt Int64.lt_iff_toInt_lt.mpr h
    have h0 : (0 : Int64).toInt = 0 := rfl
    rw [h0] at this; omega

private theorem min_i64_le_right (a b : Int64) : (Hiss.min a b).toInt ≤ b.toInt := by
  unfold Hiss.min
  by_cases h : b < a
  · simp only [h, ite_true]; omega
  · simp only [h, ite_false]
    have := mt Int64.lt_iff_toInt_lt.mpr h; omega

private theorem min_i64_nonneg (a b : Int64) (ha : 0 ≤ a.toInt) (hb : 0 ≤ b.toInt) :
    0 ≤ (Hiss.min a b).toInt := by
  unfold Hiss.min
  by_cases h : b < a
  · simp only [h, ite_true]; exact hb
  · simp only [h, ite_false]; exact ha

theorem resolve_peer_keep_alive_budget_nonneg_and_capped
    (hints : KeepAliveHints) (use_count : Int64) (cfg : ExchangeTimeouts) :
    let r := resolve_peer_keep_alive_budget hints use_count cfg
    0 ≤ r.1.toInt ∧ r.1.toInt ≤ (Hiss.max cfg.keep_alive_max_ns 0).toInt := by
  unfold resolve_peer_keep_alive_budget
  simp only [Id.run, pure, Pure.pure]
  have hmax_nn := max_i64_zero_nonneg cfg.keep_alive_max_ns
  have hdef_nn := max_i64_zero_nonneg cfg.keep_alive_default_ns
  generalize sub_sat_i64
    (Hiss.cast (Hiss.min (mul_sat_u64 hints.timeout_sec 1000000000) 9223372036854775807) : Int64)
    (Hiss.max cfg.keep_alive_threshold_margin_ns 0) = adj
  cases hints.has_max_reqs
  · simp only [Bool.false_eq_true, ite_false]
    cases hints.has_timeout
    · simp only [Bool.not_false, ite_true]
      exact ⟨min_i64_nonneg _ _ hdef_nn hmax_nn, min_i64_le_right _ _⟩
    · simp only [Bool.not_true, Bool.false_eq_true, ite_false]
      by_cases hadj : adj > 0
      · simp only [hadj, decide_true, Bool.not_true, Bool.false_eq_true, ite_false]
        have hpos : 0 < adj.toInt := by
          have := Int64.lt_iff_toInt_lt.mp (gt_iff_lt.mp hadj)
          have h0 : (0 : Int64).toInt = 0 := rfl
          rw [h0] at this; exact this
        exact ⟨min_i64_nonneg _ _ (by omega) hmax_nn, min_i64_le_right _ _⟩
      · simp only [hadj, decide_false, Bool.not_false, ite_true]
        exact ⟨by decide, hmax_nn⟩
  · simp only [ite_true]
    cases ((hints.max_reqs == 0) || ((use_count >= 0) && ((Hiss.cast use_count : UInt64) >= hints.max_reqs)))
    · simp only [Bool.false_eq_true, ite_false]
      cases hints.has_timeout
      · simp only [Bool.not_false, ite_true]
        exact ⟨min_i64_nonneg _ _ hdef_nn hmax_nn, min_i64_le_right _ _⟩
      · simp only [Bool.not_true, Bool.false_eq_true, ite_false]
        by_cases hadj : adj > 0
        · simp only [hadj, decide_true, Bool.not_true, Bool.false_eq_true, ite_false]
          have hpos : 0 < adj.toInt := by
            have := Int64.lt_iff_toInt_lt.mp (gt_iff_lt.mp hadj)
            have h0 : (0 : Int64).toInt = 0 := rfl
            rw [h0] at this; exact this
          exact ⟨min_i64_nonneg _ _ (by omega) hmax_nn, min_i64_le_right _ _⟩
        · simp only [hadj, decide_false, Bool.not_false, ite_true]
          exact ⟨by decide, hmax_nn⟩
    · simp only [ite_true]
      exact ⟨by decide, hmax_nn⟩

theorem remaining_deadline_ms_expired (deadline now : Int64) (hexp : deadline ≤ now) :
    remaining_deadline_ms deadline now = (0, false) := by
  unfold remaining_deadline_ms
  have hnot : ¬(deadline > now) := by
    rw [gt_iff_lt, Int64.lt_iff_toInt_lt]
    have := Int64.le_iff_toInt_le.mp hexp
    omega
  simp [Id.run, pure, Pure.pure, hnot]

private theorem h1e_u64_and_mask32 (x : UInt64) :
    (x &&& 0xFFFFFFFF).toNat = x.toNat % 2 ^ 32 := by
  rw [UInt64.toNat_and, show (0xFFFFFFFF : UInt64).toNat = 2 ^ 32 - 1 from rfl,
    Nat.and_two_pow_sub_one_eq_mod]

private theorem h1e_u64_shr32 (x : UInt64) :
    (Hiss.shr x 32).toNat = x.toNat / 2 ^ 32 := by
  rw [Hiss.shr_u64_nat_eq, show UInt64.ofNat (32 % 64) = 32 from rfl,
    UInt64.toNat_shiftRight, show (32 : UInt64).toNat % 64 = 32 from rfl,
    Nat.shiftRight_eq_div_pow]

private theorem h1e_mul_wide_hi_toNat (a b : UInt64) :
    (WingProofs.Gen.WireH1Exchange.mul_wide_u64 a b).2.toNat = (a.toNat * b.toNat) / 2 ^ 64 := by
  have ha : a.toNat < 2 ^ 64 := a.toBitVec.isLt
  have hb : b.toNat < 2 ^ 64 := b.toBitVec.isLt
  let a0 := a.toNat % 2 ^ 32
  let a1 := a.toNat / 2 ^ 32
  let b0 := b.toNat % 2 ^ 32
  let b1 := b.toNat / 2 ^ 32
  have ha0 : a0 < 2 ^ 32 := Nat.mod_lt _ (by decide)
  have hb0 : b0 < 2 ^ 32 := Nat.mod_lt _ (by decide)
  have ha1 : a1 < 2 ^ 32 := by dsimp only [a1]; omega
  have hb1 : b1 < 2 ^ 32 := by dsimp only [b1]; omega
  have hmul_lt : ∀ x y : Nat, x < 2 ^ 32 → y < 2 ^ 32 → x * y < 2 ^ 64 := fun x y hx hy => by
    have hle : x * y ≤ (2 ^ 32 - 1) * (2 ^ 32 - 1) :=
      Nat.mul_le_mul (Nat.le_sub_one_of_lt hx) (Nat.le_sub_one_of_lt hy)
    have hmax : (2 ^ 32 - 1) * (2 ^ 32 - 1) < 2 ^ 64 := by decide
    omega
  have hp0 : ((a &&& 0xFFFFFFFF) * (b &&& 0xFFFFFFFF)).toNat = a0 * b0 := by
    rw [UInt64.toNat_mul, h1e_u64_and_mask32, h1e_u64_and_mask32, Nat.mod_eq_of_lt (hmul_lt a0 b0 ha0 hb0)]
  have hp1 : ((a &&& 0xFFFFFFFF) * Hiss.shr b 32).toNat = a0 * b1 := by
    rw [UInt64.toNat_mul, h1e_u64_and_mask32, h1e_u64_shr32, Nat.mod_eq_of_lt (hmul_lt a0 b1 ha0 hb1)]
  have hp2 : (Hiss.shr a 32 * (b &&& 0xFFFFFFFF)).toNat = a1 * b0 := by
    rw [UInt64.toNat_mul, h1e_u64_shr32, h1e_u64_and_mask32, Nat.mod_eq_of_lt (hmul_lt a1 b0 ha1 hb0)]
  have hp3 : (Hiss.shr a 32 * Hiss.shr b 32).toNat = a1 * b1 := by
    rw [UInt64.toNat_mul, h1e_u64_shr32, h1e_u64_shr32, Nat.mod_eq_of_lt (hmul_lt a1 b1 ha1 hb1)]
  have hp0_le : a0 * b0 ≤ (2 ^ 32 - 1) * (2 ^ 32 - 1) :=
    Nat.mul_le_mul (Nat.le_sub_one_of_lt ha0) (Nat.le_sub_one_of_lt hb0)
  have hp1_le : a0 * b1 ≤ (2 ^ 32 - 1) * (2 ^ 32 - 1) :=
    Nat.mul_le_mul (Nat.le_sub_one_of_lt ha0) (Nat.le_sub_one_of_lt hb1)
  have hp2_le : a1 * b0 ≤ (2 ^ 32 - 1) * (2 ^ 32 - 1) :=
    Nat.mul_le_mul (Nat.le_sub_one_of_lt ha1) (Nat.le_sub_one_of_lt hb0)
  have hp3_le : a1 * b1 ≤ (2 ^ 32 - 1) * (2 ^ 32 - 1) :=
    Nat.mul_le_mul (Nat.le_sub_one_of_lt ha1) (Nat.le_sub_one_of_lt hb1)
  have hp0_hi : a0 * b0 / 2 ^ 32 ≤ 2 ^ 32 - 2 := by
    have : (2 ^ 32 - 1) * (2 ^ 32 - 1) / 2 ^ 32 = 2 ^ 32 - 2 := by decide
    omega
  have hp1_lo : a0 * b1 % 2 ^ 32 < 2 ^ 32 := Nat.mod_lt _ (by decide)
  have hp2_lo : a1 * b0 % 2 ^ 32 < 2 ^ 32 := Nat.mod_lt _ (by decide)
  have hp1_hi : a0 * b1 / 2 ^ 32 ≤ 2 ^ 32 - 2 := by
    have : (2 ^ 32 - 1) * (2 ^ 32 - 1) / 2 ^ 32 = 2 ^ 32 - 2 := by decide
    omega
  have hp2_hi : a1 * b0 / 2 ^ 32 ≤ 2 ^ 32 - 2 := by
    have : (2 ^ 32 - 1) * (2 ^ 32 - 1) / 2 ^ 32 = 2 ^ 32 - 2 := by decide
    omega
  let mid_u : UInt64 :=
    ((Hiss.shr ((a &&& 0xFFFFFFFF) * (b &&& 0xFFFFFFFF)) 32) +
      (((a &&& 0xFFFFFFFF) * Hiss.shr b 32) &&& 0xFFFFFFFF)) +
    ((Hiss.shr a 32 * (b &&& 0xFFFFFFFF)) &&& 0xFFFFFFFF)
  have hmid : mid_u.toNat = a0 * b0 / 2 ^ 32 + a0 * b1 % 2 ^ 32 + a1 * b0 % 2 ^ 32 := by
    dsimp only [mid_u]
    rw [UInt64.toNat_add, UInt64.toNat_add, h1e_u64_shr32, h1e_u64_and_mask32, h1e_u64_and_mask32,
      hp0, hp1, hp2, Nat.mod_eq_of_lt (by omega), Nat.mod_eq_of_lt (by omega)]
  have hmid_hi : mid_u.toNat / 2 ^ 32 ≤ 2 := by rw [hmid]; omega
  have hhi_sum_lt : a1 * b1 + a0 * b1 / 2 ^ 32 + a1 * b0 / 2 ^ 32 + mid_u.toNat / 2 ^ 32 < 2 ^ 64 := by
    have : (2 ^ 32 - 1) * (2 ^ 32 - 1) + (2 ^ 32 - 2) + (2 ^ 32 - 2) + 2 < 2 ^ 64 := by decide
    omega
  have hhi :
      ((((Hiss.shr a 32 * Hiss.shr b 32) +
          Hiss.shr ((a &&& 0xFFFFFFFF) * Hiss.shr b 32) 32) +
        Hiss.shr (Hiss.shr a 32 * (b &&& 0xFFFFFFFF)) 32) +
       Hiss.shr mid_u 32).toNat =
      a1 * b1 + a0 * b1 / 2 ^ 32 + a1 * b0 / 2 ^ 32 + mid_u.toNat / 2 ^ 32 := by
    rw [UInt64.toNat_add, UInt64.toNat_add, UInt64.toNat_add,
      hp3, h1e_u64_shr32, hp1, h1e_u64_shr32, hp2, h1e_u64_shr32]
    rw [Nat.mod_eq_of_lt (by omega : a1 * b1 + a0 * b1 / 2 ^ 32 < 2 ^ 64)]
    rw [Nat.mod_eq_of_lt (by omega : a1 * b1 + a0 * b1 / 2 ^ 32 + a1 * b0 / 2 ^ 32 < 2 ^ 64)]
    rw [Nat.mod_eq_of_lt hhi_sum_lt]
  have hlo_lt : a0 * b0 % 2 ^ 32 + (mid_u.toNat % 2 ^ 32) * 2 ^ 32 < 2 ^ 64 := by
    have : a0 * b0 % 2 ^ 32 < 2 ^ 32 := Nat.mod_lt _ (by decide)
    have : mid_u.toNat % 2 ^ 32 < 2 ^ 32 := Nat.mod_lt _ (by decide)
    omega
  have hprod :
      (a0 * b0 % 2 ^ 32 + (mid_u.toNat % 2 ^ 32) * 2 ^ 32) +
      (a1 * b1 + a0 * b1 / 2 ^ 32 + a1 * b0 / 2 ^ 32 + mid_u.toNat / 2 ^ 32) * 2 ^ 64 =
      a.toNat * b.toNat := by
    have ha_eq : a.toNat = a0 + a1 * 2 ^ 32 := by dsimp only [a0, a1]; omega
    have hb_eq : b.toNat = b0 + b1 * 2 ^ 32 := by dsimp only [b0, b1]; omega
    have hmul_exp : (a0 + a1 * 2 ^ 32) * (b0 + b1 * 2 ^ 32) =
        a0 * b0 + (a0 * b1 + a1 * b0) * 2 ^ 32 + a1 * b1 * 2 ^ 64 := by
      calc (a0 + a1 * 2 ^ 32) * (b0 + b1 * 2 ^ 32)
          = a0 * (b0 + b1 * 2 ^ 32) + (a1 * 2 ^ 32) * (b0 + b1 * 2 ^ 32) := Nat.add_mul _ _ _
        _ = (a0 * b0 + a0 * (b1 * 2 ^ 32)) + ((a1 * 2 ^ 32) * b0 + (a1 * 2 ^ 32) * (b1 * 2 ^ 32)) := by
              rw [Nat.mul_add, Nat.mul_add]
        _ = a0 * b0 + ((a0 * b1) * 2 ^ 32 + (a1 * b0) * 2 ^ 32) + (a1 * b1) * (2 ^ 32 * 2 ^ 32) := by
              have h1 : a0 * (b1 * 2 ^ 32) = (a0 * b1) * 2 ^ 32 := (Nat.mul_assoc _ _ _).symm
              have h2 : (a1 * 2 ^ 32) * b0 = (a1 * b0) * 2 ^ 32 := Nat.mul_right_comm _ _ _
              have h3 : (a1 * 2 ^ 32) * (b1 * 2 ^ 32) = (a1 * b1) * (2 ^ 32 * 2 ^ 32) := by
                rw [Nat.mul_assoc a1 (2 ^ 32), Nat.mul_left_comm (2 ^ 32) b1 (2 ^ 32), ← Nat.mul_assoc]
              rw [h1, h2, h3]; omega
        _ = a0 * b0 + (a0 * b1 + a1 * b0) * 2 ^ 32 + a1 * b1 * 2 ^ 64 := by
              rw [← Nat.add_mul, show (2 ^ 32 * 2 ^ 32 : Nat) = 2 ^ 64 by decide]
    rw [ha_eq, hb_eq, hmul_exp]
    have h0 : a0 * b0 = a0 * b0 % 2 ^ 32 + (a0 * b0 / 2 ^ 32) * 2 ^ 32 := by omega
    have h1 : a0 * b1 = a0 * b1 % 2 ^ 32 + (a0 * b1 / 2 ^ 32) * 2 ^ 32 := by omega
    have h2 : a1 * b0 = a1 * b0 % 2 ^ 32 + (a1 * b0 / 2 ^ 32) * 2 ^ 32 := by omega
    have hm : mid_u.toNat = mid_u.toNat % 2 ^ 32 + (mid_u.toNat / 2 ^ 32) * 2 ^ 32 := by omega
    omega
  unfold WingProofs.Gen.WireH1Exchange.mul_wide_u64
  dsimp only [Id.run, pure, Pure.pure]
  change ((((Hiss.shr a 32 * Hiss.shr b 32) +
        Hiss.shr ((a &&& 0xFFFFFFFF) * Hiss.shr b 32) 32) +
      Hiss.shr (Hiss.shr a 32 * (b &&& 0xFFFFFFFF)) 32) +
     Hiss.shr mid_u 32).toNat = _
  rw [hhi, ← hprod, Nat.add_mul_div_right _ _ (by decide : 0 < 2 ^ 64),
    Nat.div_eq_of_lt hlo_lt, Nat.zero_add]

/-- Exact Granlund-Montgomery reciprocal-multiplication proof for division by 1,000,000
across the entire 64-bit unsigned range `[0, 2^64 - 1]`. -/
theorem magic_div_1000000_exact (x : UInt64) :
    (Hiss.shr (mul_wide_u64 (Hiss.shr x 6) 9671406556917033398).2 13).toNat =
      x.toNat / 1000000 := by
  have hsh6 : (Hiss.shr x 6).toNat = x.toNat / 64 := by
    rw [Hiss.shr_u64_nat_eq, UInt64.toNat_shiftRight]
    have h6 : (UInt64.ofNat (6 % 64)).toNat % 64 = 6 := by decide
    rw [h6, Nat.shiftRight_eq_div_pow]
  have hxlt : x.toNat < 2 ^ 64 := x.toBitVec.isLt
  let q := Hiss.shr x 6
  have hq : q.toNat = x.toNat / 64 := hsh6
  have hqlt : q.toNat < 2 ^ 58 := by omega
  have hhi_def : (mul_wide_u64 q 9671406556917033398).2.toNat =
      (q.toNat * 9671406556917033398) / 2 ^ 64 := by
    rw [h1e_mul_wide_hi_toNat]
    rfl
  rw [Hiss.shr_u64_nat_eq, UInt64.toNat_shiftRight]
  have h13 : (UInt64.ofNat (13 % 64)).toNat % 64 = 13 := by decide
  rw [h13, Nat.shiftRight_eq_div_pow, hhi_def, Nat.div_div_eq_div_mul]
  have hdiv : x.toNat / 1000000 = q.toNat / 15625 := by
    rw [hq, Nat.div_div_eq_div_mul]
  rw [hdiv]
  have hk_bound : q.toNat / 15625 ≤ 18446744073709 := by omega
  omega

theorem remaining_deadline_ms_active_exact (deadline now : Int64) (hgt : deadline > now) :
    let r := remaining_deadline_ms deadline now
    let diff_ns := (Hiss.cast (sub_sat_i64 deadline now) : UInt64)
    let rounded_ns := add_sat_u64 diff_ns 999999
    r.2 = true ∧
    1 ≤ r.1.toNat ∧
    r.1.toNat = min (max (rounded_ns.toNat / 1000000) 1) 4294967295 := by
  dsimp only
  unfold remaining_deadline_ms
  simp only [Id.run, pure, Pure.pure, hgt, decide_true, Bool.not_true,
    Bool.false_eq_true, ite_false]
  let diff_ns := (Hiss.cast (sub_sat_i64 deadline now) : UInt64)
  let rounded_ns := add_sat_u64 diff_ns 999999
  let ms_u64 := Hiss.shr (mul_wide_u64 (Hiss.shr rounded_ns 6) 9671406556917033398).2 13
  have hms : ms_u64.toNat = rounded_ns.toNat / 1000000 := magic_div_1000000_exact rounded_ns
  have hmax_toNat : (Hiss.max ms_u64 1).toNat = max ms_u64.toNat 1 := by
    unfold Hiss.max
    rw [Nat.max_def]
    by_cases h : ms_u64 < 1
    · have hlt := UInt64.lt_iff_toNat_lt.mp h
      have h1 : (1 : UInt64).toNat = 1 := rfl
      rw [h1] at hlt
      simp only [h, ite_true]
      split <;> omega
    · have hge := mt UInt64.lt_iff_toNat_lt.mpr h
      have h1 : (1 : UInt64).toNat = 1 := rfl
      rw [h1] at hge
      simp only [h, ite_false]
      split <;> omega
  have hclamped_toNat : (Hiss.min (Hiss.max ms_u64 1) 4294967295).toNat =
      min (max ms_u64.toNat 1) 4294967295 := by
    unfold Hiss.min
    rw [Nat.min_def]
    by_cases h : (4294967295 : UInt64) < Hiss.max ms_u64 1
    · have hlt := UInt64.lt_iff_toNat_lt.mp h
      have hcap : (4294967295 : UInt64).toNat = 4294967295 := rfl
      rw [hmax_toNat, hcap] at hlt
      simp only [h, ite_true]
      split <;> omega
    · have hge := mt UInt64.lt_iff_toNat_lt.mpr h
      have hcap : (4294967295 : UInt64).toNat = 4294967295 := rfl
      rw [hmax_toNat, hcap] at hge
      simp only [h, ite_false, hmax_toNat]
      split <;> omega
  have hmin_lt : min (max ms_u64.toNat 1) 4294967295 < 2 ^ 32 := by
    rw [Nat.min_def]; split <;> omega
  have hmin_ge1 : 1 ≤ min (max ms_u64.toNat 1) 4294967295 := by
    rw [Nat.min_def, Nat.max_def]; split <;> split <;> omega
  have hcast32 : (Hiss.cast (Hiss.min (Hiss.max ms_u64 1) 4294967295) : UInt32).toNat =
      (Hiss.min (Hiss.max ms_u64 1) 4294967295).toNat := by
    rw [Hiss.cast_u64_u32_eq]
    simp only [UInt32.toNat_ofBitVec, BitVec.toNat_setWidth]
    change (Hiss.min (Hiss.max ms_u64 1) 4294967295).toNat % 2 ^ 32 = _
    rw [hclamped_toNat, Nat.mod_eq_of_lt hmin_lt]
  change True ∧
    1 ≤ (Hiss.cast (Hiss.min (Hiss.max ms_u64 1) 4294967295) : UInt32).toNat ∧
    (Hiss.cast (Hiss.min (Hiss.max ms_u64 1) 4294967295) : UInt32).toNat =
      min (max (rounded_ns.toNat / 1000000) 1) 4294967295
  refine ⟨trivial, ?_, ?_⟩
  · rw [hcast32, hclamped_toNat]; exact hmin_ge1
  · rw [hcast32, hclamped_toNat, hms]

end WingProofs.WireH1ExchangeProps

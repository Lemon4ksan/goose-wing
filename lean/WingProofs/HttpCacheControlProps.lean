-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import Hiss
import WingProofs.Gen.HttpCacheControl

namespace WingProofs.HttpCacheControlProps

open WingProofs.Gen.HttpCacheControl

theorem cache_control_flag_bits_disjoint :
    (CC_NO_STORE &&& CC_NO_CACHE) = 0 ∧
    (CC_NO_STORE &&& CC_PRIVATE) = 0 ∧
    (CC_PRIVATE &&& CC_PUBLIC) = 0 ∧
    (CC_MUST_REVALIDATE &&& CC_PROXY_REVALIDATE) = 0 ∧
    (CC_HAS_MAX_AGE &&& CC_HAS_S_MAXAGE) = 0 ∧
    (CC_STALE_WHILE_REVALIDATE &&& CC_STALE_IF_ERROR) = 0 := by
  decide

theorem cache_control_default_all_flags_false :
    let cc : CacheControl := {}
    is_no_store cc = false ∧ is_no_cache cc = false ∧
    is_must_revalidate cc = false ∧ is_proxy_revalidate cc = false ∧
    is_must_understand cc = false ∧ is_private cc = false ∧
    is_public cc = false ∧ is_immutable cc = false ∧
    is_only_if_cached cc = false ∧ is_no_transform cc = false ∧
    has_invalid_freshness cc = false ∧ has_max_age cc = false ∧
    has_s_maxage cc = false ∧ has_max_stale cc = false ∧
    has_min_fresh cc = false ∧ has_stale_while_revalidate cc = false ∧
    has_stale_if_error cc = false := by
  decide

theorem cache_control_flag_accessors_iff (cc : CacheControl) :
    (is_no_store cc = true ↔ (cc.flags &&& CC_NO_STORE) ≠ 0) ∧
    (is_no_cache cc = true ↔ (cc.flags &&& CC_NO_CACHE) ≠ 0) ∧
    (is_private cc = true ↔ (cc.flags &&& CC_PRIVATE) ≠ 0) ∧
    (is_public cc = true ↔ (cc.flags &&& CC_PUBLIC) ≠ 0) ∧
    (is_immutable cc = true ↔ (cc.flags &&& CC_IMMUTABLE) ≠ 0) ∧
    (has_max_age cc = true ↔ (cc.flags &&& CC_HAS_MAX_AGE) ≠ 0) ∧
    (has_s_maxage cc = true ↔ (cc.flags &&& CC_HAS_S_MAXAGE) ≠ 0) := by
  unfold is_no_store is_no_cache is_private is_public is_immutable has_max_age has_s_maxage
  simp [Id.run, pure, Pure.pure]

private theorem forIn_delta_acc_spec (xs : List UInt8) (acc : Int64)
    (hlo : 0 ≤ acc.toInt) (hhi : acc.toInt ≤ 2147483647) :
    ∀ res,
      ForIn.forIn (m := Hiss.Res) xs ((none : Option (Int32 × Bool)), acc) (fun b r =>
        if !((b >= 48) && (b <= 57)) then pure (ForInStep.done (some (0, false), r.2))
        else
          let digit := b - 48
          pure (ForInStep.yield (none, Hiss.min ((r.2 * 10) + (Hiss.cast digit : Int64)) (Hiss.cast MAX_DELTA_SECONDS : Int64)))) =
      .ok res →
      (match res.1 with
       | some p => p = (0, false)
       | none => 0 ≤ res.2.toInt ∧ res.2.toInt ≤ 2147483647) := by
  induction xs generalizing acc with
  | nil =>
    intro res h
    simp only [List.forIn_nil, pure, Except.pure, Except.ok.injEq] at h
    subst h
    exact ⟨hlo, hhi⟩
  | cons x xs ih =>
    intro res h
    cases hc : !((x >= 48) && (x <= 57))
    · simp only [List.forIn_cons, hc, Bool.false_eq_true, ite_false, pure, Except.pure,
        Hiss.bind_ok] at h
      have hdig_lt : (x - 48).toNat ≤ 9 := by
        have ht : ((x >= 48) && (x <= 57)) = true := by
          cases hd : ((x >= 48) && (x <= 57))
          · rw [hd] at hc; cases hc
          · rfl
        simp only [Bool.and_eq_true, decide_eq_true_eq] at ht
        have hge := UInt8.le_iff_toNat_le.mp ht.1
        have hle := UInt8.le_iff_toNat_le.mp ht.2
        have h48 : (48 : UInt8).toNat = 48 := rfl
        have h57 : (57 : UInt8).toNat = 57 := rfl
        rw [h48] at hge; rw [h57] at hle
        change (x.toBitVec - (48 : UInt8).toBitVec).toNat ≤ 9
        rw [BitVec.toNat_sub]
        have hx : x.toBitVec.toNat = x.toNat := rfl
        have hxlt : x.toNat < 2 ^ 8 := x.toBitVec.isLt
        have h48b : (48 : UInt8).toBitVec.toNat = 48 := rfl
        rw [hx, h48b]; omega
      have hcast_d : (Hiss.cast (x - 48) : Int64).toInt = ((x - 48).toNat : Int) := by
        rw [Hiss.cast_u8_i64_eq, Int64.toInt, Int64.toBitVec_ofBitVec, BitVec.toInt_eq_toNat_bmod,
          BitVec.toNat_setWidth]
        have hlt8 : (x - 48).toNat < 2 ^ 8 := (x - 48).toBitVec.isLt
        change Int.bmod (((x - 48).toNat % 2 ^ 64 : Nat) : Int) (2 ^ 64) = _
        rw [Nat.mod_eq_of_lt (by omega), Int.bmod_eq_of_le (by omega) (by omega)]
      have hmul : (acc * 10).toInt = acc.toInt * 10 := by
        rw [Int64.toInt_mul]
        have h10 : (10 : Int64).toInt = 10 := rfl
        rw [h10]; exact Int.bmod_eq_of_le (by omega) (by omega)
      have hadd : (acc * 10 + (Hiss.cast (x - 48) : Int64)).toInt =
          acc.toInt * 10 + ((x - 48).toNat : Int) := by
        rw [Int64.toInt_add, hmul, hcast_d]
        exact Int.bmod_eq_of_le (by omega) (by omega)
      have hmax_c : (Hiss.cast MAX_DELTA_SECONDS : Int64).toInt = 2147483647 := rfl
      let acc' := Hiss.min ((acc * 10) + (Hiss.cast (x - 48) : Int64)) (Hiss.cast MAX_DELTA_SECONDS : Int64)
      have hacc'_b : 0 ≤ acc'.toInt ∧ acc'.toInt ≤ 2147483647 := by
        dsimp only [acc']; unfold Hiss.min
        by_cases hlt : (Hiss.cast MAX_DELTA_SECONDS : Int64) < (acc * 10 + (Hiss.cast (x - 48) : Int64))
        · simp only [hlt, ite_true, hmax_c]; omega
        · simp only [hlt, ite_false]
          have hnot := mt Int64.lt_iff_toInt_lt.mpr hlt
          rw [hmax_c] at hnot; omega
      exact ih acc' hacc'_b.1 hacc'_b.2 res h
    · simp only [List.forIn_cons, hc, ite_true, pure, Except.pure, Hiss.bind_ok,
        Except.ok.injEq] at h
      subst h; rfl

theorem parse_delta_seconds_ok_nonneg_and_clamped (raw : Array UInt8) (v : Int32)
    (hok : parse_delta_seconds raw = .ok (v, true)) :
    0 ≤ v.toInt ∧ v.toInt ≤ 2147483647 := by
  unfold parse_delta_seconds at hok
  cases ht1 : trim_lws raw with
  | error e => rw [ht1] at hok; simp only [Bind.bind, Except.bind] at hok; cases hok
  | ok s1 =>
    rw [ht1] at hok; simp only [Hiss.bind_ok] at hok
    cases ht2 : trim_byte s1 34 with
    | error e => rw [ht2] at hok; simp only [Bind.bind, Except.bind] at hok; cases hok
    | ok s2 =>
      rw [ht2] at hok; simp only [Hiss.bind_ok] at hok
      cases ht3 : trim_lws s2 with
      | error e => rw [ht3] at hok; simp only [Bind.bind, Except.bind] at hok; cases hok
      | ok s =>
        rw [ht3] at hok; simp only [Hiss.bind_ok] at hok
        cases hpos : !(Hiss.len s > 0)
        · simp only [hpos, Bool.false_eq_true, ite_false] at hok
          rw [← Array.forIn_toList] at hok
          cases hloop : (ForIn.forIn (m := Hiss.Res) s.toList ((none : Option (Int32 × Bool)), (0 : Int64)) (fun b __s =>
            if !((b >= 48) && (b <= 57)) then pure (ForInStep.done (some (0, false), __s.2))
            else
              pure (ForInStep.yield (none, Hiss.min ((__s.2 * 10) + (Hiss.cast (b - 48) : Int64)) (Hiss.cast MAX_DELTA_SECONDS : Int64))))) with
          | error e => rw [hloop] at hok; simp only [Bind.bind, Except.bind] at hok; cases hok
          | ok res =>
            have hspec := forIn_delta_acc_spec s.toList 0 (by decide) (by decide) res hloop
            rw [hloop] at hok; simp only [Hiss.bind_ok] at hok
            rcases res with ⟨opt, acc_f⟩
            cases opt with
            | some p =>
              dsimp only at hspec hok
              subst hspec
              simp only [pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hok
              exact Bool.noConfusion hok.2
            | none =>
              dsimp only at hspec hok
              simp only [pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hok
              rcases hok with ⟨rfl, _⟩
              rw [Hiss.cast_i64_i32_eq, Int32.toInt, Int32.toBitVec_ofBitVec,
                BitVec.toInt_eq_toNat_bmod, BitVec.toNat_setWidth]
              have ha_nat : acc_f.toBitVec.toNat = acc_f.toInt.toNat := by
                have hto := BitVec.toInt_eq_toNat_bmod acc_f.toBitVec
                have hlt : acc_f.toBitVec.toNat < 2 ^ 64 := acc_f.toBitVec.isLt
                change acc_f.toInt = Int.bmod (acc_f.toBitVec.toNat : Int) (2 ^ 64) at hto
                unfold Int.bmod at hto; dsimp only at hto
                split at hto <;> omega
              change 0 ≤ Int.bmod ((acc_f.toBitVec.toNat % 2 ^ 32 : Nat) : Int) (2 ^ 32) ∧
                Int.bmod ((acc_f.toBitVec.toNat % 2 ^ 32 : Nat) : Int) (2 ^ 32) ≤ 2147483647
              rw [ha_nat, Nat.mod_eq_of_lt (by omega), Int.bmod_eq_of_le (by omega) (by omega)]
              omega
        · simp only [hpos, ite_true, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hok
          exact Bool.noConfusion hok.2

theorem has_unclosed_quote_cc_empty_false :
    has_unclosed_quote_cc #[] = false := by
  decide

theorem has_unclosed_quote_cc_vectors :
    has_unclosed_quote_cc #[34, 97, 34] = false ∧
    has_unclosed_quote_cc #[34, 97] = true ∧
    has_unclosed_quote_cc #[34, 92, 34, 34] = false ∧
    has_unclosed_quote_cc #[34, 92, 34] = true := by
  decide

end WingProofs.HttpCacheControlProps

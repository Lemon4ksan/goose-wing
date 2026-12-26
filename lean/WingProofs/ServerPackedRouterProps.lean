-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.ServerPackedRouter` (generated from server/packed_router.goose).
-- Covers `make_packed_meta` field fidelity, overflow-safe `add_u16_len` exact bounds `[0, 65535]`,
-- and `calc_packed_catchall_span` ordering (`start_off ≤ end_off`) and fail-closed overflow rejection.
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.ServerPackedRouter

namespace WingProofs.ServerPackedRouterProps

open Hiss
open WingProofs.Gen.ServerPackedRouter

#guard add_u16_len 100 50 == (150, true)
#guard add_u16_len 65535 1 == (0, false)
#guard add_u16_len 100 (-1) == (0, false)
#guard calc_packed_catchall_span 10 true 5 == (11, 16, true)
#guard calc_packed_catchall_span 10 false 5 == (10, 15, true)
#guard calc_packed_catchall_span 65535 true 0 == (0, 0, false)

-- `make_packed_meta` preserves all 5 routing/security policy fields verbatim.
theorem make_packed_meta_preserves_fields (n : RadixNode) :
    (make_packed_meta n).handler_id = n.handler_id ∧
    (make_packed_meta n).entries_mask = n.entries_mask ∧
    (make_packed_meta n).pso_mask = n.pso_mask ∧
    (make_packed_meta n).ingress_mask = n.ingress_mask ∧
    (make_packed_meta n).egress_mask = n.egress_mask := by
  unfold make_packed_meta
  exact ⟨rfl, rfl, rfl, rfl, rfl⟩

private theorem add_sat_u64_small_exact (a b : UInt64)
    (ha : a.toNat ≤ 65535) (hb : b.toNat ≤ 65535) :
    (add_sat_u64 a b).toNat = a.toNat + b.toNat := by
  unfold add_sat_u64 sat_mask_u64 ct_lt_u64
  dsimp only [Id.run, pure, Pure.pure]
  have hsum : (a + b).toNat = a.toNat + b.toNat := by
    rw [UInt64.toNat_add, Nat.mod_eq_of_lt (by omega)]
  have hdiff : (a + b - a).toNat = b.toNat := by
    rw [UInt64.toNat_sub, hsum]; omega
  have hzero : (Hiss.shr (((~~~(a + b)) &&& a) ||| (((~~~(a + b)) ^^^ a) &&& (a + b - a))) 63) &&& 1 = 0 := by
    apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    rw [UInt64.toBitVec_and, BitVec.toNat_and, Hiss.shr_u64_nat_eq,
      show UInt64.ofNat (63 % 64) = 63 from rfl]
    change (((((~~~(a + b)) &&& a) ||| (((~~~(a + b)) ^^^ a) &&& (a + b - a))) >>> (63 : UInt64)).toNat &&& 1) = 0
    have hlt63 : (((~~~(a + b)) &&& a) ||| (((~~~(a + b)) ^^^ a) &&& (a + b - a))).toNat < 2 ^ 63 := by
      have h1 : ((~~~(a + b)) &&& a).toNat < 2 ^ 63 := by
        rw [UInt64.toNat_and]; have := Nat.and_le_right (n := (~~~(a + b)).toNat) (m := a.toNat); omega
      have h2 : (((~~~(a + b)) ^^^ a) &&& (a + b - a)).toNat < 2 ^ 63 := by
        rw [UInt64.toNat_and]
        have := Nat.and_le_right (n := ((~~~(a + b)) ^^^ a).toNat) (m := (a + b - a).toNat); omega
      rw [UInt64.toNat_or]; exact Nat.or_lt_two_pow h1 h2
    rw [UInt64.toNat_shiftRight, show (63 : UInt64).toNat % 64 = 63 from rfl,
      Nat.shiftRight_eq_div_pow, Nat.div_eq_of_lt hlt63]
    rfl
  rw [hzero, show (0 : UInt64) - (0 &&& 1) = 0 from rfl,
    show (a + b) ||| 0 = a + b from UInt64.eq_of_toBitVec_eq BitVec.or_zero]
  exact hsum

-- Exact characterization of `add_u16_len`: succeeds iff `0 ≤ delta` and `base + delta ≤ 65535`,
-- returning the exact non-wrapping sum, and fails closed with `(0, false)` otherwise.
theorem add_u16_len_exact (base : UInt16) (delta : Int64) :
    ((add_u16_len base delta).2 = true ↔
      0 ≤ delta.toInt ∧ (base.toNat : Int) + delta.toInt ≤ 65535) ∧
    ((add_u16_len base delta).2 = true →
      ((add_u16_len base delta).1.toNat : Int) = (base.toNat : Int) + delta.toInt) ∧
    ((add_u16_len base delta).2 = false → add_u16_len base delta = (0, false)) := by
  unfold add_u16_len
  dsimp only [Id.run, pure, Pure.pure]
  have h0i : (0 : Int64).toInt = 0 := rfl
  have h65i : (65535 : Int64).toInt = 65535 := by decide
  have hb_lt : base.toNat < 65536 := base.toBitVec.isLt
  by_cases hrange : 0 ≤ delta.toInt ∧ delta.toInt ≤ 65535
  · have hge0 : delta ≥ 0 := Int64.le_iff_toInt_le.mpr (by omega)
    have hle65 : delta ≤ 65535 := Int64.le_iff_toInt_le.mpr (by omega)
    simp only [hge0, hle65, decide_true, Bool.and_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    have hcb : (Hiss.cast base : UInt64).toNat = base.toNat := by
      rw [Hiss.cast_u16_u64_eq]
      change (base.toBitVec.setWidth 64).toNat = base.toNat
      rw [BitVec.toNat_setWidth, Nat.mod_eq_of_lt (by omega)]; rfl
    have hcd : (Hiss.cast delta : UInt64).toNat = delta.toInt.toNat := by
      rw [Hiss.cast_i64_u64_eq]
      change delta.toBitVec.toNat = delta.toInt.toNat
      have hti : delta.toBitVec.toInt = delta.toInt := rfl
      have htn : (delta.toInt.toNat : Int) = delta.toInt := Int.toNat_of_nonneg hrange.1
      have hcond := BitVec.toInt_eq_toNat_cond delta.toBitVec
      have hlt : delta.toBitVec.toNat < 2 ^ 63 := by split at hcond <;> omega
      rw [ite_eq_left (by omega)] at hcond; omega
    have htn : (delta.toInt.toNat : Int) = delta.toInt := Int.toNat_of_nonneg hrange.1
    have hsum := add_sat_u64_small_exact (Hiss.cast base : UInt64) (Hiss.cast delta : UInt64)
      (by omega) (by omega)
    rw [hcb, hcd] at hsum
    by_cases hfit : (base.toNat : Int) + delta.toInt ≤ 65535
    · have hle_u : add_sat_u64 (Hiss.cast base : UInt64) (Hiss.cast delta : UInt64) ≤ 65535 := by
        rw [UInt64.le_iff_toNat_le, hsum, show (65535 : UInt64).toNat = 65535 by decide]; omega
      simp only [hle_u, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
      refine ⟨⟨fun _ => ⟨hrange.1, hfit⟩, fun _ => trivial⟩, fun _ => ?_, (fun h => nomatch h)⟩
      rw [Hiss.cast_u64_u16_eq]
      change (((add_sat_u64 (Hiss.cast base : UInt64) (Hiss.cast delta : UInt64)).toBitVec.setWidth 16).toNat : Int) = _
      rw [BitVec.toNat_setWidth]
      have hsum' : (add_sat_u64 (Hiss.cast base : UInt64) (Hiss.cast delta : UInt64)).toBitVec.toNat =
          base.toNat + delta.toInt.toNat := hsum
      rw [hsum', Nat.mod_eq_of_lt (by omega)]; omega
    · have hgt_u : ¬(add_sat_u64 (Hiss.cast base : UInt64) (Hiss.cast delta : UInt64) ≤ 65535) := by
        intro hle; have := UInt64.le_iff_toNat_le.mp hle
        rw [hsum, show (65535 : UInt64).toNat = 65535 by decide] at this; omega
      simp only [hgt_u, decide_false, Bool.not_false, ↓reduceIte]
      exact ⟨⟨(fun h => nomatch h), fun h => absurd h.2 hfit⟩, (fun h => nomatch h), fun _ => trivial⟩
  · have hnot : (decide (delta ≥ 0) && decide (delta ≤ 65535)) = false := by
      cases hc : (decide (delta ≥ 0) && decide (delta ≤ 65535))
      · rfl
      · exfalso; simp only [Bool.and_eq_true, decide_eq_true_eq] at hc
        have h1 := Int64.le_iff_toInt_le.mp hc.1
        have h2 := Int64.le_iff_toInt_le.mp hc.2
        exact hrange ⟨by omega, by omega⟩
    simp only [hnot, Bool.not_false, ↓reduceIte]
    exact ⟨⟨(fun h => nomatch h), fun h => absurd ⟨h.1, by omega⟩ hrange⟩,
      (fun h => nomatch h), fun _ => trivial⟩

-- `calc_packed_catchall_span` guarantees valid slice ordering `start_off ≤ end_off` whenever `ok = true`.
theorem calc_packed_catchall_span_ordered (cursor : UInt16) (skip_slash : Bool) (catch_len : Int64)
    (hok : (calc_packed_catchall_span cursor skip_slash catch_len).2.2 = true) :
    (calc_packed_catchall_span cursor skip_slash catch_len).1 ≤
      (calc_packed_catchall_span cursor skip_slash catch_len).2.1 ∧
    0 ≤ catch_len.toInt := by
  unfold calc_packed_catchall_span at hok ⊢
  dsimp only [Id.run, pure, Pure.pure] at hok ⊢
  simp only [Bool.and_eq_true] at hok
  have h2 := add_u16_len_exact (add_u16_len cursor (if skip_slash then 1 else 0)).1 catch_len
  have hbounds := h2.1.mp hok.2
  have heq := h2.2.1 hok.2
  refine ⟨UInt16.le_iff_toNat_le.mpr (by omega), hbounds.1⟩

end WingProofs.ServerPackedRouterProps

-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Pure-kernel formal proofs over `WingProofs.Gen.H3QpackInternal`
-- (translated from goose-wing/http3/qpack_internal.goose, RFC 9204 QPACK).
import Hiss
import WingProofs.Gen.H3QpackInternal

namespace WingProofs.H3QpackInternalProps

open Hiss
open WingProofs.Gen.H3QpackInternal

theorem qpack_entry_cost_overhead (nlen vlen : UInt64) :
    qpack_entry_cost nlen vlen = (nlen + vlen) + 32 := by
  rfl

private theorem forall_u8_of_16x16 (P : UInt8 → Bool)
    (h : (List.range 16).all (fun hi =>
      (List.range 16).all (fun lo => P (UInt8.ofNat (hi * 16 + lo)))) = true)
    (b : UInt8) : P b = true := by
  have hlt : b.toNat < 256 := b.toBitVec.isLt
  have hhi : b.toNat / 16 ∈ List.range 16 := List.mem_range.mpr (by omega)
  have hlo : b.toNat % 16 ∈ List.range 16 := List.mem_range.mpr (by omega)
  have h1 := List.all_eq_true.mp h (b.toNat / 16) hhi
  have h2 := List.all_eq_true.mp h1 (b.toNat % 16) hlo
  have heq : UInt8.ofNat (b.toNat / 16 * 16 + b.toNat % 16) = b := by
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change (b.toNat / 16 * 16 + b.toNat % 16) % 256 = b.toNat; omega
  rwa [heq] at h2

theorem is_qpack_token_char_rejects_uppercase_and_ctl (c : UInt8)
    (h : is_qpack_token_char c = true) :
    ¬(65 ≤ c.toNat ∧ c.toNat ≤ 90) ∧ 33 ≤ c.toNat ∧ c.toNat ≤ 126 := by
  have hall := forall_u8_of_16x16
    (fun x => (!is_qpack_token_char x) || ((!((65 ≤ x) && (x ≤ 90))) && ((33 ≤ x) && (x ≤ 126))))
    (by decide) c
  rw [h] at hall
  simp only [Bool.not_true, Bool.false_or, Bool.and_eq_true, Bool.not_eq_true',
    decide_eq_true_eq, UInt8.le_iff_toNat_le] at hall
  have h65 : (65 : UInt8).toNat = 65 := rfl
  have h90 : (90 : UInt8).toNat = 90 := rfl
  have h33 : (33 : UInt8).toNat = 33 := rfl
  have h126 : (126 : UInt8).toNat = 126 := rfl
  rw [h65, h90, h33, h126] at hall
  have hnu : ¬(65 ≤ c.toNat ∧ c.toNat ≤ 90) := by
    intro ⟨h1, h2⟩
    have := hall.1
    simp [h1, h2] at this
  exact ⟨hnu, hall.2.1, hall.2.2⟩

theorem validate_qpack_field_name_rejects_empty_and_bare_colon :
    validate_qpack_field_name #[] = .ok false ∧
    validate_qpack_field_name #[58] = .ok false := by
  decide

theorem validate_qpack_field_val_empty_true :
    validate_qpack_field_val #[] = .ok true := by
  decide

#guard validate_qpack_field_val " hello".toUTF8.data == .ok false
#guard validate_qpack_field_val "hello ".toUTF8.data == .ok false
#guard validate_qpack_field_val "\thello".toUTF8.data == .ok false
#guard validate_qpack_field_val "hello\t".toUTF8.data == .ok false
#guard validate_qpack_field_val "he\rllo".toUTF8.data == .ok false
#guard validate_qpack_field_val "hello".toUTF8.data == .ok true
#guard validate_qpack_field_val "".toUTF8.data == .ok true

theorem validate_literal_inputs_rejects_empty_name (val : Array UInt8) :
    validate_literal_inputs #[] val = .ok false := by
  unfold validate_literal_inputs
  have h0 : ¬(Hiss.len (#[] : Array UInt8) > 0) := by decide
  simp [h0, pure, Except.pure]

theorem resolve_qpack_dyn_abs_post_base_spec (base ric rel_idx : UInt64)
    (abs_idx : UInt64)
    (hok : resolve_qpack_dyn_abs base ric rel_idx true = (abs_idx, true)) :
    abs_idx.toNat = base.toNat + rel_idx.toNat ∧ abs_idx < ric := by
  unfold resolve_qpack_dyn_abs at hok
  simp only [Id.run, pure, Pure.pure, ite_true] at hok
  by_cases hroom : (0xFFFFFFFFFFFFFFFF - base) ≥ rel_idx
  · simp only [hroom, decide_true, Bool.not_true, Bool.false_eq_true, ite_false, Prod.mk.injEq] at hok
    rcases hok with ⟨rfl, hlt⟩
    have hge : rel_idx.toNat ≤ (0xFFFFFFFFFFFFFFFF - base).toNat :=
      UInt64.le_iff_toNat_le.mp hroom
    have hblt : base.toNat < 2 ^ 64 := base.toBitVec.isLt
    have hrlt : rel_idx.toNat < 2 ^ 64 := rel_idx.toBitVec.isLt
    have hsub : (0xFFFFFFFFFFFFFFFF - base).toNat = 2 ^ 64 - 1 - base.toNat := by
      change ((BitVec.ofNat 64 0xFFFFFFFFFFFFFFFF) - base.toBitVec).toNat = _
      rw [BitVec.toNat_sub]
      have hff : (BitVec.ofNat 64 0xFFFFFFFFFFFFFFFF).toNat = 2 ^ 64 - 1 := by decide
      have hbn : base.toBitVec.toNat = base.toNat := rfl
      rw [hff, hbn]
      omega
    have hadd : (base + rel_idx).toNat = (base.toNat + rel_idx.toNat) % 2 ^ 64 :=
      UInt64.toNat_add base rel_idx
    exact ⟨by omega, of_decide_eq_true hlt⟩
  · simp [hroom] at hok

theorem resolve_qpack_dyn_abs_pre_base_spec (base ric rel_idx : UInt64)
    (abs_idx : UInt64)
    (hok : resolve_qpack_dyn_abs base ric rel_idx false = (abs_idx, true)) :
    rel_idx.toNat < base.toNat ∧
    abs_idx.toNat = base.toNat - rel_idx.toNat - 1 ∧
    abs_idx < ric := by
  unfold resolve_qpack_dyn_abs at hok
  simp only [Id.run, pure, Pure.pure, Bool.false_eq_true, ite_false] at hok
  by_cases hgt : base > rel_idx
  · simp only [hgt, decide_true, Bool.not_true, Bool.false_eq_true, ite_false, Prod.mk.injEq] at hok
    rcases hok with ⟨rfl, hlt⟩
    have hlt_br : rel_idx.toNat < base.toNat := UInt64.lt_iff_toNat_lt.mp hgt
    have hb_lt : base.toNat < 2 ^ 64 := base.toBitVec.isLt
    have hr_lt : rel_idx.toNat < 2 ^ 64 := rel_idx.toBitVec.isLt
    have hs1 : (base - rel_idx).toNat = base.toNat - rel_idx.toNat := by
      change (base.toBitVec - rel_idx.toBitVec).toNat = _
      rw [BitVec.toNat_sub]
      have hbn : base.toBitVec.toNat = base.toNat := rfl
      have hrn : rel_idx.toBitVec.toNat = rel_idx.toNat := rfl
      rw [hbn, hrn]
      by_cases hr0 : rel_idx.toNat = 0
      · rw [hr0]; omega
      · omega
    have hs2 : ((base - rel_idx) - 1).toNat = base.toNat - rel_idx.toNat - 1 := by
      change ((base - rel_idx).toBitVec - (1 : UInt64).toBitVec).toNat = _
      rw [BitVec.toNat_sub]
      have h1n : (1 : UInt64).toBitVec.toNat = 1 := rfl
      have hsn : (base - rel_idx).toBitVec.toNat = (base - rel_idx).toNat := rfl
      rw [hsn, h1n, hs1]; omega
    exact ⟨hlt_br, hs2, of_decide_eq_true hlt⟩
  · simp [hgt] at hok

theorem qpack_plan_eviction_already_within_target (tbl : QpackTable) (target : UInt64)
    (he : tbl.entries = #[]) (hle : tbl.used_bytes ≤ target) :
    qpack_plan_eviction tbl target = (0, 0, tbl.used_bytes, true) := by
  unfold qpack_plan_eviction
  rw [he]
  simp only [Id.run, pure, Pure.pure, Bind.bind, ← Array.forIn_toList, 
    List.forIn_nil, hle, decide_true, Bool.not_true, Bool.false_eq_true, ite_false]
  rfl

theorem qpack_plan_eviction_empty_over_target_fails (tbl : QpackTable) (target : UInt64)
    (he : tbl.entries = #[]) (hgt : target < tbl.used_bytes) :
    qpack_plan_eviction tbl target = (0, 0, 0, false) := by
  unfold qpack_plan_eviction
  rw [he]
  have hnotle : ¬(tbl.used_bytes ≤ target) := fun h => by
    have := UInt64.le_iff_toNat_le.mp h
    have := UInt64.lt_iff_toNat_lt.mp hgt; omega
  simp only [Id.run, pure, Pure.pure, Bind.bind, ← Array.forIn_toList, 
    List.forIn_nil, hnotle, decide_false, Bool.not_false, ite_true]

end WingProofs.H3QpackInternalProps

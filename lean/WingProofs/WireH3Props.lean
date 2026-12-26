-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import Hiss
import WingProofs.Gen.WireH3

namespace WingProofs.WireH3Props

open Hiss
open WingProofs.Gen.WireH3

private theorem forIn_list_forbid_auth (xs : List UInt8) :
    ForIn.forIn (m := Id) xs ((none : Option Bool), ()) (fun b _ =>
      if !(!is_forbidden_authority_byte b) then pure (ForInStep.done (some false, ()))
      else pure (ForInStep.yield (none, ()))) =
    pure (if xs.any is_forbidden_authority_byte then some false else none, ()) := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    cases h : is_forbidden_authority_byte x
    · simp only [List.forIn_cons, List.any_cons, h, Bool.not_false, Bool.not_true,
        Bool.false_eq_true, ite_false, Bool.false_or]
      exact ih
    · simp only [List.forIn_cons, List.any_cons, h, Bool.not_true, Bool.not_false,
        ite_true, Bool.true_or]; rfl

theorem is_valid_h3_request_stream_id_iff (sid : UInt64) :
    is_valid_h3_request_stream_id sid = true ↔
      sid ≤ QUIC_VARINT_MAX ∧ (sid &&& 0x03) = 0 := by
  unfold is_valid_h3_request_stream_id
  simp [Id.run, pure, Pure.pure]

theorem is_valid_h3_request_stream_id_rejects_server_and_uni (sid : UInt64)
    (h : sid.toNat % 4 ≠ 0) :
    is_valid_h3_request_stream_id sid = false := by
  cases hv : is_valid_h3_request_stream_id sid
  · rfl
  · exfalso
    have h2 := ((is_valid_h3_request_stream_id_iff sid).mp hv).2
    have hm : (sid &&& 0x03).toNat = sid.toNat % 4 := by
      rw [UInt64.toNat_and]
      exact Nat.and_two_pow_sub_one_eq_mod sid.toNat 2
    have h0 := congrArg UInt64.toNat h2
    change (sid &&& 0x03).toNat = 0 at h0
    omega

theorem is_valid_authority_iff (val : Array UInt8) (hlen : val.size < 2 ^ 63) :
    is_valid_authority val = true ↔
      val.size > 0 ∧ val.toList.any is_forbidden_authority_byte = false := by
  unfold is_valid_authority
  by_cases hpos : 0 < val.size
  · have hgt : Hiss.len val > 0 := by
      rw [gt_iff_lt, Int64.lt_iff_toInt_lt, Hiss.int64_len_toInt val hlen]
      have h0 : (0 : Int64).toInt = 0 := rfl; rw [h0]; omega
    simp only [hgt, decide_true, Bool.not_true, Bool.false_eq_true, ite_false]
    rw [← Array.forIn_toList, forIn_list_forbid_auth]
    cases h : val.toList.any is_forbidden_authority_byte <;>
      simp [hpos, Id.run, pure, Pure.pure, Bind.bind]
  · have hng : ¬(Hiss.len val > 0) := by
      rw [gt_iff_lt, Int64.lt_iff_toInt_lt, Hiss.int64_len_toInt val hlen]
      have h0 : (0 : Int64).toInt = 0 := rfl; rw [h0]; omega
    simp [hng, hpos, Id.run, pure, Pure.pure]

theorem is_valid_scheme_empty_false :
    is_valid_scheme #[] = .ok false := by
  unfold is_valid_scheme
  have h0 : ¬(Hiss.len (#[] : Array UInt8) > 0) := by decide
  simp [h0, pure, Except.pure]

theorem is_valid_path_empty_false :
    is_valid_path #[] = .ok false := by
  unfold is_valid_path
  have h0 : ¬(Hiss.len (#[] : Array UInt8) > 0) := by decide
  simp [h0, pure, Except.pure]

theorem is_valid_path_asterisk_ok :
    is_valid_path #[42] = .ok true := by
  decide

theorem is_valid_h3_pseudo_fields_trailer_forbids_all_pseudos (p : PseudoHeaders)
    (htr : p.is_trailer = true) :
    is_valid_h3_pseudo_fields p = .ok
      (!p.has_status && !((((p.has_method || p.has_scheme) || p.has_path) || p.has_authority) || p.has_protocol)) := by
  unfold is_valid_h3_pseudo_fields
  simp [htr, pure, Except.pure]

theorem is_valid_h3_pseudo_fields_response_status_spec (p : PseudoHeaders)
    (hntr : p.is_trailer = false) (hst : p.has_status = true) :
    is_valid_h3_pseudo_fields p = .ok
      ((((!((((p.has_method || p.has_scheme) || p.has_path) || p.has_authority) || p.has_protocol)) &&
         (p.status >= 100)) && (p.status <= 599)) && (p.status != 101)) := by
  unfold is_valid_h3_pseudo_fields
  simp [hntr, hst, pure, Except.pure]

theorem is_valid_h3_pseudo_fields_forbids_101 (p : PseudoHeaders)
    (hntr : p.is_trailer = false) (hst : p.has_status = true) (h101 : p.status = 101) :
    is_valid_h3_pseudo_fields p = .ok false := by
  rw [is_valid_h3_pseudo_fields_response_status_spec p hntr hst, h101]
  simp

theorem is_valid_h3_request_pseudo_fields_missing_method_false (p : PseudoHeaders)
    (hnm : p.has_method = false) :
    is_valid_h3_request_pseudo_fields p = .ok false := by
  unfold is_valid_h3_request_pseudo_fields
  simp [hnm, pure, Except.pure]

theorem is_valid_h3_request_pseudo_fields_classic_connect_forbids_scheme_or_path (p : PseudoHeaders)
    (hm : p.has_method = true) (hcm : p.method = #[67, 79, 78, 78, 69, 67, 84])
    (htok : is_valid_token_swar #[67, 79, 78, 78, 69, 67, 84] = .ok true)
    (hnp : p.has_protocol = false) (hlen : p.authority.size < 2 ^ 63)
    (hbad : p.has_authority = false ∨ p.has_scheme = true ∨ p.has_path = true) :
    is_valid_h3_request_pseudo_fields p = .ok false := by
  unfold is_valid_h3_request_pseudo_fields
  have hslice_c : Hiss.slice (#[67, 79, 78, 78, 69, 67, 84] : Array UInt8) 0
      (Hiss.len (#[67, 79, 78, 78, 69, 67, 84] : Array UInt8)) =
      .ok #[67, 79, 78, 78, 69, 67, 84] := by decide
  have hslice_a : Hiss.slice p.authority 0 (Hiss.len p.authority) = .ok p.authority := by
    unfold Hiss.slice
    have h0i : (0 : Int64).toInt = 0 := rfl
    have hli : (Hiss.len p.authority).toInt = (p.authority.size : Int) :=
      Hiss.int64_len_toInt p.authority hlen
    simp [h0i, hli]
  simp only [hm, hcm, hnp, hslice_c, Hiss.bind_ok, htok, ite_true, Bool.not_true,
    Bool.false_eq_true, ite_false, beq_self_eq_true, Bool.not_false, pure, Except.pure]
  cases ha : p.has_authority
  · simp
  · simp only [hslice_a, Hiss.bind_ok, ite_true]
    cases is_valid_authority p.authority
    · simp
    · rcases hbad with hfa | hsc | hpa
      · rw [ha] at hfa; cases hfa
      · simp [hsc]
      · simp [hpa]

#guard is_valid_token_swar #[67, 79, 78, 78, 69, 67, 84] == .ok true
#guard is_valid_h3_request_pseudo_fields {
  method := #[67, 79, 78, 78, 69, 67, 84], has_method := true,
  authority := #[101, 120, 46, 99, 111, 109, 58, 52, 52, 51], has_authority := true
} == .ok true
#guard is_valid_h3_request_pseudo_fields {
  method := #[67, 79, 78, 78, 69, 67, 84], has_method := true,
  authority := #[101, 120, 46, 99, 111, 109, 58, 52, 52, 51], has_authority := true,
  path := #[47], has_path := true
} == .ok false

end WingProofs.WireH3Props

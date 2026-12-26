-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.ServerPipelineIngress` (generated from server/pipeline_ingress_internal.goose).
-- Covers RFC 7239 Forwarded port validation, custom forwarding header detection, canonical IPv4
-- length/format bounds, and auth wall-clock floor gating (`MIN_AUTH_UNIX_WALL_SEC = 2020-01-01`).
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.ServerPipelineIngress

namespace WingProofs.ServerPipelineIngressProps

open Hiss
open WingProofs.Gen.ServerPipelineIngress

#guard parse_port_number #[] == (-1, false)
#guard parse_port_number #[52, 52, 51] == (443, true)
#guard parse_port_number #[54, 53, 53, 51, 53] == (65535, true)
#guard parse_port_number #[54, 53, 53, 51, 54] == (-1, false)
#guard is_valid_forwarded_port #[56, 48] == .ok true
#guard is_valid_forwarded_port #[48] == .ok false
#guard is_valid_forwarded_port #[95] == .ok false
#guard is_valid_forwarded_port #[95, 112, 111, 114, 116] == .ok true
#guard is_canonical_ipv4_fast #[49, 50, 55, 46, 48, 46, 48, 46, 49] == true
#guard is_canonical_ipv4_fast #[48, 49, 46, 48, 46, 48, 46, 49] == false
#guard is_canonical_ipv4_fast #[50, 53, 54, 46, 48, 46, 48, 46, 49] == false
#guard resolve_auth_wall_ns 0 == .ok 0
#guard resolve_auth_wall_ns 1577836800000000000 == .ok 1577836800000000000

theorem parse_port_number_rejects_empty : parse_port_number #[] = (-1, false) := rfl

-- RFC 7239 §6: `is_valid_forwarded_port` rejects empty strings and bare obfuscated `_`.
theorem forwarded_port_rejects_empty_and_bare_underscore :
    is_valid_forwarded_port #[] = .ok false ∧
    is_valid_forwarded_port #[95] = .ok false := ⟨rfl, rfl⟩

-- `has_custom_forwarding_header` returns true iff at least one entry has `well_known_id = 0xFF`.
theorem has_custom_forwarding_header_iff (map : HeaderMap) :
    has_custom_forwarding_header map = true ↔
      ∃ e ∈ map.entries, e.well_known_id = 0xFF := by
  have hlist : ∀ l : List HeaderEntry,
      (Id.run do
        for e in l do
          if e.well_known_id == 0xFF then return true
        return false) = true ↔ ∃ e ∈ l, e.well_known_id = 0xFF := by
    intro l
    induction l with
    | nil => simp [Id.run, List.forIn_nil, bind, pure, Pure.pure]
    | cons x xs ih =>
      by_cases hff : x.well_known_id = 0xFF
      · simp only [Id.run, List.forIn_cons, hff, beq_self_eq_true, ↓reduceIte,
          bind, pure, Pure.pure, true_iff]
        exact ⟨x, List.mem_cons_self, hff⟩
      · have hlhs :
            (Id.run do
              for e in x :: xs do
                if e.well_known_id == 0xFF then return true
              return false) =
            (Id.run do
              for e in xs do
                if e.well_known_id == 0xFF then return true
              return false) := by
          simp only [Id.run, List.forIn_cons, beq_false_of_ne hff, Bool.false_eq_true,
            ↓reduceIte, bind, pure, Pure.pure]
        rw [hlhs, ih]
        constructor
        · rintro ⟨e, hm, hf⟩; exact ⟨e, List.mem_cons_of_mem _ hm, hf⟩
        · rintro ⟨e, hm, hf⟩
          rcases List.mem_cons.mp hm with rfl | hm'
          · exact absurd hf hff
          · exact ⟨e, hm', hf⟩
  unfold has_custom_forwarding_header
  simp only [Id.run]
  rw [← Array.forIn_toList (m := Id)]
  change (Id.run do
    for e in map.entries.toList do
      if e.well_known_id == 0xFF then return true
    return false) = true ↔ _
  rw [hlist map.entries.toList]
  constructor
  · rintro ⟨e, hm, hf⟩; exact ⟨e, by simpa using hm, hf⟩
  · rintro ⟨e, hm, hf⟩; exact ⟨e, by simpa using hm, hf⟩

-- `is_canonical_ipv4_fast` strictly enforces dotted-quad length bounds `[7, 15]`.
theorem is_canonical_ipv4_fast_length_bounds (ip : Array UInt8) (hsz : ip.size < 2 ^ 63)
    (hoob : ip.size < 7 ∨ 15 < ip.size) :
    is_canonical_ipv4_fast ip = false := by
  have hlen := Hiss.int64_len_toInt ip hsz
  have h7 : (7 : Int64).toInt = 7 := rfl
  have h15 : (15 : Int64).toInt = 15 := rfl
  have hnot : (decide (Hiss.len ip >= 7) && decide (Hiss.len ip <= 15)) = false := by
    cases hc : (decide (Hiss.len ip >= 7) && decide (Hiss.len ip <= 15))
    · rfl
    · exfalso; simp only [Bool.and_eq_true, decide_eq_true_eq] at hc
      have hge := Int64.le_iff_toInt_le.mp hc.1
      have hle := Int64.le_iff_toInt_le.mp hc.2
      omega
  unfold is_canonical_ipv4_fast
  simp [Id.run, pure, Pure.pure, hnot]

-- `resolve_auth_wall_ns` is total (never divides by zero) and ALWAYS returns either `0` or `now_ns`.
theorem resolve_auth_wall_ns_total_and_dichotomy (now_ns : UInt64) :
    ∃ r, resolve_auth_wall_ns now_ns = .ok r ∧ (r = 0 ∨ r = now_ns) := by
  unfold resolve_auth_wall_ns Hiss.div_euclid
  simp only [Hiss.goose_int_toInt_u64,
    show GooseInt.signed UInt64 = false from rfl,
    show ((1000000000 : UInt64).toNat : Int) = 1000000000 from rfl,
    show ((1000000000 : Int) == 0) = false from rfl,
    Bool.false_and, Bool.false_eq_true, ↓reduceIte, bind, Except.bind, pure, Except.pure]
  split
  · exact ⟨now_ns, rfl, Or.inr rfl⟩
  · exact ⟨0, rfl, Or.inl rfl⟩

end WingProofs.ServerPipelineIngressProps

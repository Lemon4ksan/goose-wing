-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.NetIsolation` (generated from net/isolation.goose).
-- Covers browser network-partition key delimiter/CTL injection blocking, fail-closed overflow
-- rejection on NAK/NIK equality, and strict cross-tenant/cross-partition isolation guarantees.
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.NetIsolation

namespace WingProofs.NetIsolationProps

open Hiss
open WingProofs.Gen.NetIsolation

#guard has_invalid_partition_key_byte #[101, 120, 97, 109, 112, 108, 101] == false
#guard has_invalid_partition_key_byte #[10] == true
#guard has_invalid_partition_key_byte #[123] == true
#guard has_invalid_partition_key_byte #[44] == true
#guard has_invalid_partition_key_byte #[125] == true
#guard has_invalid_partition_key_byte #[0x7F] == true
#guard empty_network_isolation_key.is_empty == true
#guard empty_network_isolation_key.overflowed == false

-- Exact byte-level characterization: rejects CTLs (`< 0x20`), DEL (`0x7F`), and delimiters `{`, `,`, `}`.
theorem has_invalid_partition_key_byte_iff (s : Array UInt8) :
    has_invalid_partition_key_byte s = true ↔
      ∃ b ∈ s, b < 0x20 ∨ b = 0x7F ∨ b = 123 ∨ b = 44 ∨ b = 125 := by
  have hlist : ∀ l : List UInt8,
      (Id.run do
        for b in l do
          if ((((b < 0x20) || (b == 0x7F)) || (b == 123)) || (b == 44)) || (b == 125) then
            return true
        return false) = true ↔
      ∃ b ∈ l, b < 0x20 ∨ b = 0x7F ∨ b = 123 ∨ b = 44 ∨ b = 125 := by
    intro l
    induction l with
    | nil => simp [Id.run, List.forIn_nil, bind, pure, Pure.pure]
    | cons x xs ih =>
      by_cases hb : x < 0x20 ∨ x = 0x7F ∨ x = 123 ∨ x = 44 ∨ x = 125
      · have ht : (((((x < 0x20) || (x == 0x7F)) || (x == 123)) || (x == 44)) || (x == 125)) = true := by
          simp only [Bool.or_eq_true, decide_eq_true_eq, beq_iff_eq, or_assoc]; exact hb
        simp only [Id.run, List.forIn_cons, ht, ↓reduceIte, bind, pure, Pure.pure, true_iff]
        exact ⟨x, List.mem_cons_self, hb⟩
      · have hf : (((((x < 0x20) || (x == 0x7F)) || (x == 123)) || (x == 44)) || (x == 125)) = false := by
          cases hc : (((((x < 0x20) || (x == 0x7F)) || (x == 123)) || (x == 44)) || (x == 125))
          · rfl
          · exfalso; simp only [Bool.or_eq_true, decide_eq_true_eq, beq_iff_eq, or_assoc] at hc
            exact hb hc
        have hlhs :
            (Id.run do
              for b in x :: xs do
                if ((((b < 0x20) || (b == 0x7F)) || (b == 123)) || (b == 44)) || (b == 125) then
                  return true
              return false) =
            (Id.run do
              for b in xs do
                if ((((b < 0x20) || (b == 0x7F)) || (b == 123)) || (b == 44)) || (b == 125) then
                  return true
              return false) := by
          simp only [Id.run, List.forIn_cons, hf, Bool.false_eq_true, ↓reduceIte,
            bind, pure, Pure.pure]
        rw [hlhs, ih]
        constructor
        · rintro ⟨b, hm, hp⟩; exact ⟨b, List.mem_cons_of_mem _ hm, hp⟩
        · rintro ⟨b, hm, hp⟩
          rcases List.mem_cons.mp hm with rfl | hm'
          · exact absurd hp hb
          · exact ⟨b, hm', hp⟩
  unfold has_invalid_partition_key_byte
  simp only [Id.run]
  rw [← Array.forIn_toList (m := Id)]
  change (Id.run do
    for b in s.toList do
      if ((((b < 0x20) || (b == 0x7F)) || (b == 123)) || (b == 44)) || (b == 125) then
        return true
    return false) = true ↔ _
  rw [hlist s.toList]
  constructor
  · rintro ⟨b, hm, hp⟩; exact ⟨b, by simpa using hm, hp⟩
  · rintro ⟨b, hm, hp⟩; exact ⟨b, by simpa using hm, hp⟩

-- Fail-closed truncation isolation: overflowed NAKs NEVER match any key (not even themselves).
theorem nak_equals_rejects_overflow (a b : NetworkAnonymizationKey)
    (h : a.overflowed = true ∨ b.overflowed = true) :
    network_anonymization_key_equals a b = .ok false := by
  unfold network_anonymization_key_equals
  rcases h with ha | hb
  · simp [ha, pure, Except.pure]
  · simp [hb, pure, Except.pure]

-- Cross-partition isolation: ANY difference in nonce, cross-site bit, partition ID, or worker session
-- strictly prevents connection-pool sharing (`network_anonymization_key_equals = .ok false`).
theorem nak_equals_requires_matching_metadata (a b : NetworkAnonymizationKey)
    (hdiff : a.nonce ≠ b.nonce ∨ a.is_cross_site ≠ b.is_cross_site ∨
      a.network_isolation_partition ≠ b.network_isolation_partition ∨
      a.worker_session_id ≠ b.worker_session_id) :
    network_anonymization_key_equals a b = .ok false := by
  unfold network_anonymization_key_equals
  by_cases hov : a.overflowed = true ∨ b.overflowed = true
  · rcases hov with ha | hb
    · simp [ha, pure, Except.pure]
    · simp [hb, pure, Except.pure]
  · simp only [not_or, Bool.not_eq_true] at hov
    simp only [hov.1, hov.2, Bool.not_false, Bool.and_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    by_cases h1 : a.nonce ≠ b.nonce
    · simp [bne_iff_ne.mpr h1, pure, Except.pure]
    · by_cases h2 : a.is_cross_site ≠ b.is_cross_site
      · simp [bne_iff_ne.mpr h2, pure, Except.pure]
      · by_cases h3 : a.network_isolation_partition ≠ b.network_isolation_partition
        · simp [bne_iff_ne.mpr h3, pure, Except.pure]
        · have h4 : a.worker_session_id ≠ b.worker_session_id := by
            rcases hdiff with h | h | h | h
            · exact absurd h h1
            · exact absurd h h2
            · exact absurd h h3
            · exact h
          simp [bne_iff_ne.mpr h4, pure, Except.pure]

-- Fail-closed NIK isolation: overflowed or mismatched emptiness/cross-site flags NEVER match.
theorem nik_equals_rejects_overflow_or_mismatch (a b : NetworkIsolationKey)
    (h : a.overflowed = true ∨ b.overflowed = true ∨ a.is_empty ≠ b.is_empty ∨
      (a.is_empty = false ∧ a.is_cross_site ≠ b.is_cross_site)) :
    network_isolation_key_equals a b = .ok false := by
  unfold network_isolation_key_equals
  rcases h with ha | hb | hemp | ⟨hne, hcs⟩
  · simp [ha, pure, Except.pure]
  · simp [hb, pure, Except.pure]
  · by_cases ho : a.overflowed || b.overflowed
    · cases ha : a.overflowed <;> cases hb : b.overflowed <;> simp_all [pure, Except.pure]
    · cases ha : a.overflowed <;> cases hb : b.overflowed <;> simp_all [bne_iff_ne.mpr hemp, pure, Except.pure]
  · by_cases ho : a.overflowed || b.overflowed
    · cases ha : a.overflowed <;> cases hb : b.overflowed <;> simp_all [pure, Except.pure]
    · cases ha : a.overflowed <;> cases hb : b.overflowed <;> cases he2 : b.is_empty <;>
        simp_all [bne_iff_ne.mpr hcs, pure, Except.pure]

-- Empty NIK matches every non-overflowed empty NIK and NEVER matches a populated NIK.
theorem nik_equals_empty_iff (k : NetworkIsolationKey) :
    network_isolation_key_equals empty_network_isolation_key k = .ok (k.is_empty && !k.overflowed) := by
  unfold network_isolation_key_equals empty_network_isolation_key
  dsimp only [Id.run, pure, Pure.pure]
  cases k.is_empty <;> cases k.overflowed <;> simp [Except.pure]

end WingProofs.NetIsolationProps

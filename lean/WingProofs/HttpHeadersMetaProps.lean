-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Pure-kernel formal proofs over `WingProofs.Gen.HttpHeadersMeta`
-- (translated from goose-wing/http/headers.goose, RFC 9110 §7.6.1, RFC 9112 §3.2).
import WingProofs.Gen.HttpHeadersMeta

namespace WingProofs.HttpHeadersMetaProps

open Hiss
open WingProofs.Gen.HttpHeadersMeta

#guard is_protected_end_to_end_header "Host".toUTF8.data == .ok true
#guard is_protected_end_to_end_header "Content-Length".toUTF8.data == .ok true
#guard is_protected_end_to_end_header "Authorization".toUTF8.data == .ok true
#guard is_protected_end_to_end_header "Cookie".toUTF8.data == .ok true
#guard is_protected_end_to_end_header "Set-Cookie".toUTF8.data == .ok true
#guard is_protected_end_to_end_header "X-Forwarded-For".toUTF8.data == .ok true
#guard is_protected_end_to_end_header "Client-Cert".toUTF8.data == .ok true
#guard is_protected_end_to_end_header "Content-Security-Policy".toUTF8.data == .ok true
#guard is_protected_end_to_end_header "Access-Control-Allow-Origin".toUTF8.data == .ok true
#guard is_protected_end_to_end_header "Sec-Fetch-Site".toUTF8.data == .ok true
#guard is_protected_end_to_end_header "Sec-WebSocket-Key".toUTF8.data == .ok false
#guard is_protected_end_to_end_header "Sec-WebSocket-Version".toUTF8.data == .ok false
#guard is_protected_end_to_end_header "X-Custom-Header".toUTF8.data == .ok false

theorem is_ok_iff (err : HeaderParseError) :
    is_ok__HeaderParseError err = true ↔ err = HeaderParseError.None := by
  unfold is_ok__HeaderParseError
  cases err <;> decide

theorem entry_flag_predicates_disjoint (e : HeaderEntry) :
    (is_sensitive e = ((e.flags &&& 2) != 0)) ∧
    (is_cookie_state e = ((e.flags &&& 16) != 0)) ∧
    (is_challenge e = ((e.flags &&& 32) != 0)) ∧
    (is_security_state e = ((e.flags &&& 64) != 0)) ∧
    (is_non_cacheable e = ((e.flags &&& 128) != 0)) := by
  unfold is_sensitive is_cookie_state is_challenge is_security_state is_non_cacheable
    HEADER_FLAG_SENSITIVE HEADER_FLAG_COOKIE_STATE HEADER_FLAG_CHALLENGE
    HEADER_FLAG_SECURITY_STATE HEADER_FLAG_NON_CACHEABLE
  simp [Id.run, pure, Pure.pure]

theorem validate_host_header_conflict_rejects_duplicate (map : HeaderMap) (val : Array UInt8) :
    let (err, m') := validate_host_header_conflict map val true
    err = HeaderParseError.InvalidHeaderName ∧ m'.valid = false := by
  unfold validate_host_header_conflict
  simp [Id.run, pure, Pure.pure]

private theorem forIn_list_host_guard (map : HeaderMap) (xs : List UInt8) (bad : UInt8 → Bool) :
    ForIn.forIn (m := Id) xs ((none : Option (HeaderParseError × HeaderMap)), map) (fun b st =>
      if bad b then
        let m := { st.2 with valid := false }
        pure (ForInStep.done (some (HeaderParseError.InvalidHeaderValue, m), m))
      else
        pure (ForInStep.yield (none, st.2))) =
    pure (if xs.any bad then
      (some (HeaderParseError.InvalidHeaderValue, { map with valid := false }), { map with valid := false })
    else
      (none, map)) := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    cases hbx : bad x
    · simp only [List.forIn_cons, List.any_cons, hbx, Bool.false_eq_true, ite_false, Bool.false_or]
      exact ih
    · simp only [List.forIn_cons, List.any_cons, hbx, ite_true, Bool.true_or]; rfl

theorem validate_host_header_conflict_spec (map : HeaderMap) (val : Array UInt8) :
    let (err, m') := validate_host_header_conflict map val false
    (err = HeaderParseError.None ↔
      ∀ b ∈ val.toList,
        0x20 < b ∧ b ≠ 0x7F ∧ b ≠ 47 ∧ b ≠ 63 ∧ b ≠ 35 ∧ b ≠ 64 ∧ b ≠ 44) ∧
    (err ≠ HeaderParseError.None → m'.valid = false) := by
  unfold validate_host_header_conflict
  simp only [Bool.false_eq_true, ite_false]
  let bad : UInt8 → Bool := fun b =>
    ((((((b <= 0x20) || (b == 0x7F)) || (b == 47)) || (b == 63)) || (b == 35)) || (b == 64)) || (b == 44)
  have hbad_iff : ∀ b : UInt8, bad b = false ↔
      0x20 < b ∧ b ≠ 0x7F ∧ b ≠ 47 ∧ b ≠ 63 ∧ b ≠ 35 ∧ b ≠ 64 ∧ b ≠ 44 := by
    intro b
    dsimp only [bad]
    simp only [Bool.or_eq_false_iff, beq_eq_false_iff_ne, decide_eq_false_iff_not, UInt8.lt_iff_toNat_lt,
      UInt8.le_iff_toNat_le]
    constructor
    · intro ⟨⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩, h6⟩, h7⟩
      exact ⟨by omega, h2, h3, h4, h5, h6, h7⟩
    · intro ⟨h1, h2, h3, h4, h5, h6, h7⟩
      exact ⟨⟨⟨⟨⟨⟨by omega, h2⟩, h3⟩, h4⟩, h5⟩, h6⟩, h7⟩
  have hloop : (Id.run (do
      let mut map := map
      for b in val do
        if bad b then
          map := { map with valid := false }
          return (HeaderParseError.InvalidHeaderValue, map)
      return (HeaderParseError.None, map))) =
      if val.toList.any bad then
        (HeaderParseError.InvalidHeaderValue, { map with valid := false })
      else
        (HeaderParseError.None, map) := by
    dsimp only
    rw [← Array.forIn_toList, forIn_list_host_guard]
    cases val.toList.any bad <;> rfl
  change (let r := Id.run (do
      let mut map := map
      for b in val do
        if bad b then
          map := { map with valid := false }
          return (HeaderParseError.InvalidHeaderValue, map)
      return (HeaderParseError.None, map))
    (r.1 = HeaderParseError.None ↔
      ∀ b ∈ val.toList, 0x20 < b ∧ b ≠ 0x7F ∧ b ≠ 47 ∧ b ≠ 63 ∧ b ≠ 35 ∧ b ≠ 64 ∧ b ≠ 44) ∧
    (r.1 ≠ HeaderParseError.None → r.2.valid = false))
  rw [hloop]
  cases hany : val.toList.any bad
  · simp only [Bool.false_eq_true, ite_false]
    refine ⟨⟨fun _ b hb => ?_, fun _ => trivial⟩, fun h => absurd rfl h⟩
    have hnot : bad b ≠ true := by
      intro ht
      have := List.any_eq_true.mpr ⟨b, hb, ht⟩
      rw [hany] at this; cases this
    have hbf : bad b = false := by cases hbc : bad b <;> simp_all
    exact (hbad_iff b).mp hbf
  · simp only [ite_true]
    refine ⟨⟨fun h => HeaderParseError.noConfusion h, fun hall => ?_⟩, fun _ => trivial⟩
    exfalso
    rcases List.any_eq_true.mp hany with ⟨b, hb, hbt⟩
    have hbf := (hbad_iff b).mpr (hall b hb)
    rw [hbf] at hbt; cases hbt

theorem is_persisted_header_excluded_zero_allows_all (entry_flags : UInt8) :
    is_persisted_header_excluded 0 entry_flags = false := by
  unfold is_persisted_header_excluded PERSIST_SANS_COOKIES PERSIST_SANS_CHALLENGES
    PERSIST_SANS_NON_CACHEABLE PERSIST_SANS_SECURITY_STATE
  simp [Id.run, pure, Pure.pure]

theorem is_persisted_header_excluded_iff (pf : UInt32) (ef : UInt8) :
    is_persisted_header_excluded pf ef = true ↔
      (((pf &&& 1) ≠ 0 ∧ (ef &&& 16) ≠ 0) ∨
       ((pf &&& 2) ≠ 0 ∧ (ef &&& 32) ≠ 0) ∨
       ((pf &&& 4) ≠ 0 ∧ (ef &&& 128) ≠ 0) ∨
       ((pf &&& 8) ≠ 0 ∧ (ef &&& 64) ≠ 0)) := by
  unfold is_persisted_header_excluded PERSIST_SANS_COOKIES PERSIST_SANS_CHALLENGES
    PERSIST_SANS_NON_CACHEABLE PERSIST_SANS_SECURITY_STATE
    HEADER_FLAG_COOKIE_STATE HEADER_FLAG_CHALLENGE
    HEADER_FLAG_NON_CACHEABLE HEADER_FLAG_SECURITY_STATE
  simp only [Id.run, pure, Pure.pure]
  split
  · rename_i h1
    simp only [Bool.and_eq_true, bne_iff_ne] at h1
    simp [h1]
  · rename_i h1
    split
    · rename_i h2
      simp only [Bool.and_eq_true, bne_iff_ne] at h2
      simp [h2]
    · rename_i h2
      split
      · rename_i h3
        simp only [Bool.and_eq_true, bne_iff_ne] at h3
        simp [h3]
      · rename_i h3
        simp only [Bool.and_eq_true, bne_iff_ne] at h1 h2 h3 ⊢
        constructor
        · intro h4; exact Or.inr (Or.inr (Or.inr h4))
        · intro hor
          rcases hor with c1 | c2 | c3 | c4
          · exact absurd c1 h1
          · exact absurd c2 h2
          · exact absurd c3 h3
          · exact c4

theorem is_protected_end_to_end_header_empty_false :
    is_protected_end_to_end_header #[] = .ok false := by
  decide

#guard is_protected_end_to_end_header "age".toUTF8.data == .ok true
#guard is_protected_end_to_end_header "access-control-allow-origin".toUTF8.data == .ok true
#guard is_protected_end_to_end_header "access-control-allow-credentials".toUTF8.data == .ok true
#guard is_protected_end_to_end_header "access-control-expose-headers".toUTF8.data == .ok true
#guard is_protected_end_to_end_header "access-control-max-age".toUTF8.data == .ok true
#guard is_protected_end_to_end_header "x".toUTF8.data == .ok false

end WingProofs.HttpHeadersMetaProps

-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.ServerReply` (generated from server/reply.goose).
-- Covers HTTP `Location` redirect response-splitting / CRLF / space / DEL rejection and
-- XSS dangerous-scheme (`javascript:`, `data:`, `vbscript:`) blocking.
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.ServerReply

namespace WingProofs.ServerReplyProps

open Hiss
open WingProofs.Gen.ServerReply

#guard is_safe_redirect_location #[] == .ok false
#guard is_safe_redirect_location #[47, 108, 111, 103, 105, 110] == .ok true
#guard is_safe_redirect_location #[47, 97, 13, 10, 88, 58, 32, 49] == .ok false
#guard is_safe_redirect_location #[47, 97, 32, 98] == .ok false
#guard is_safe_redirect_location #[106, 97, 118, 97, 115, 99, 114, 105, 112, 116, 58, 97, 108, 101, 114, 116, 40, 49, 41] == .ok false
#guard is_safe_redirect_location #[100, 97, 116, 97, 58, 116, 101, 120, 116, 47, 104, 116, 109, 108] == .ok false
#guard is_safe_redirect_location #[118, 98, 115, 99, 114, 105, 112, 116, 58, 120] == .ok false

theorem redirect_location_rejects_empty :
    is_safe_redirect_location #[] = .ok false := rfl

-- HTTP response-splitting & control-character defense: ANY byte `≤ 0x20` (NUL, TAB, LF, CR, space)
-- or DEL (`0x7F`) anywhere in `location` causes `is_safe_redirect_location` to return `.ok false`.
theorem redirect_location_rejects_ctl_space_del (loc : Array UInt8) (hsz : loc.size < 2 ^ 63)
    (hbad : ∃ b ∈ loc, b ≤ 0x20 ∨ b = 0x7F) :
    is_safe_redirect_location loc = .ok false := by
  have hlen := Hiss.int64_len_toInt loc hsz
  have hne : 0 < loc.size := by
    rcases hbad with ⟨b, hb, _⟩
    cases he : loc.size
    · exfalso
      have hemp : loc.toList = [] := List.eq_nil_of_length_eq_zero (by simpa using he)
      have hm : b ∈ loc.toList := by simpa using hb
      rw [hemp] at hm; cases hm
    · omega
  have hgt0 : Hiss.len loc > 0 := Int64.lt_iff_toInt_lt.mpr (by
    have h0 : (0 : Int64).toInt = 0 := rfl; omega)
  have hlist : ∀ l : List UInt8, (∃ b ∈ l, b ≤ 0x20 ∨ b = 0x7F) →
      (forIn (m := Res) l (none, ()) fun b _ =>
        if !((b > 0x20) && (b != 0x7F)) then pure (ForInStep.done (some false, ()))
        else pure (ForInStep.yield (none, ()))) = .ok (some false, ()) := by
    intro l
    induction l with
    | nil => rintro ⟨b, hm, _⟩; cases hm
    | cons x xs ih =>
      rintro ⟨b, hm, hb⟩
      by_cases hx : x ≤ 0x20 ∨ x = 0x7F
      · have hf : ((x > 0x20) && (x != 0x7F)) = false := by
          cases hc : ((x > 0x20) && (x != 0x7F))
          · rfl
          · exfalso; simp only [Bool.and_eq_true, decide_eq_true_eq, bne_iff_ne] at hc
            rcases hx with hle | heq
            · exact UInt8.not_lt.mpr hle hc.1
            · exact hc.2 heq
        simp only [List.forIn_cons, hf, Bool.not_false, ↓reduceIte, bind, Except.bind,
          pure, Except.pure]
      · have hgt : x > 0x20 := UInt8.not_le.mp (fun h => hx (Or.inl h))
        have hne7f : x ≠ 0x7F := fun h => hx (Or.inr h)
        have ht : ((x > 0x20) && (x != 0x7F)) = true := by
          simp [hgt, bne_iff_ne.mpr hne7f]
        simp only [List.forIn_cons, ht, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
          bind, Except.bind, pure, Except.pure]
        rcases List.mem_cons.mp hm with rfl | hm'
        · exact absurd hb hx
        · exact ih ⟨b, hm', hb⟩
  unfold is_safe_redirect_location
  simp only [hgt0, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  rw [← Array.forIn_toList (m := Res)]
  have hbad_l : ∃ b ∈ loc.toList, b ≤ 0x20 ∨ b = 0x7F := by
    rcases hbad with ⟨b, hm, hb⟩; exact ⟨b, by simpa using hm, hb⟩
  have hfor := hlist loc.toList hbad_l
  rw [hfor]
  simp only [bind, Except.bind, pure, Except.pure]

-- Short clean locations (`1 ≤ len < 5`, all bytes printable non-space non-DEL) never match
-- `javascript:` (11), `data:` (5), or `vbscript:` (9), so they are ALWAYS accepted.
theorem redirect_location_short_printable_accepted (loc : Array UInt8)
    (h1 : 1 ≤ loc.size) (h5 : loc.size < 5)
    (hclean : ∀ b ∈ loc, b > 0x20 ∧ b ≠ 0x7F) :
    is_safe_redirect_location loc = .ok true := by
  have hlen := Hiss.int64_len_toInt loc (by omega)
  have hgt0 : Hiss.len loc > 0 := Int64.lt_iff_toInt_lt.mpr (by
    have h0 : (0 : Int64).toInt = 0 := rfl; omega)
  have hlist : ∀ l : List UInt8, (∀ b ∈ l, b > 0x20 ∧ b ≠ 0x7F) →
      (forIn (m := Res) l (none, ()) fun b _ =>
        if !((b > 0x20) && (b != 0x7F)) then pure (ForInStep.done (some false, ()))
        else pure (ForInStep.yield (none, ()))) = .ok (none, ()) := by
    intro l
    induction l with
    | nil => intro _; simp [List.forIn_nil, pure, Except.pure]
    | cons x xs ih =>
      intro hall
      have hx := hall x List.mem_cons_self
      have ht : ((x > 0x20) && (x != 0x7F)) = true := by
        simp [hx.1, bne_iff_ne.mpr hx.2]
      simp only [List.forIn_cons, ht, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
        bind, Except.bind, pure, Except.pure]
      exact ih (fun b hb => hall b (List.mem_cons_of_mem _ hb))
  have hlt11 : ¬(Hiss.len loc >= 11) := fun h => by
    have := Int64.le_iff_toInt_le.mp h; have : (11 : Int64).toInt = 11 := rfl; omega
  have hlt5 : ¬(Hiss.len loc >= 5) := fun h => by
    have := Int64.le_iff_toInt_le.mp h; have : (5 : Int64).toInt = 5 := rfl; omega
  have hlt9 : ¬(Hiss.len loc >= 9) := fun h => by
    have := Int64.le_iff_toInt_le.mp h; have : (9 : Int64).toInt = 9 := rfl; omega
  unfold is_safe_redirect_location starts_with_fold
  simp only [hgt0, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  rw [← Array.forIn_toList (m := Res)]
  have hfor := hlist loc.toList (fun b hb => hclean b (by simpa using hb))
  rw [hfor]
  have hlen11 : Hiss.len (#[106, 97, 118, 97, 115, 99, 114, 105, 112, 116, 58] : Array UInt8) = 11 := rfl
  have hlen5 : Hiss.len (#[100, 97, 116, 97, 58] : Array UInt8) = 5 := rfl
  have hlen9 : Hiss.len (#[118, 98, 115, 99, 114, 105, 112, 116, 58] : Array UInt8) = 9 := rfl
  simp only [hlen11, hlen5, hlen9, hlt11, hlt5, hlt9, decide_false, Bool.not_false,
    ↓reduceIte, bind, Except.bind, pure, Except.pure]

end WingProofs.ServerReplyProps

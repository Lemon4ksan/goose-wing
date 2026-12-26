-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import WingProofs.Gen.SecurityFetchPolicy

/-!
Pure-kernel formal proofs for `security/fetch_policy_internal.goose` (`WingProofs.Gen.SecurityFetchPolicy`).

Proves RFC 8941 Structured Field Values and origin-port validation invariants:
- `is_valid_sf_bool` exact iff (`"?0"` or `"?1"`).
- `is_valid_sf_param_key` exact RFC 8941 §3.1.2 iff (non-empty, starts with `[a-z*]`, all chars
  in `[a-z0-9_.*-]`).
- `is_tchar` totality across all 256 byte values (`TCHAR_LUT`).
- `is_valid_sf_quoted_val` rejects empty/short strings.
- `is_valid_sf_binary` rejects short/unframed byte sequences.
- `is_valid_origin_port` rejects empty and `> 5`-digit strings.
-/

namespace WingProofs.SecurityFetchPolicyProps

open Hiss
open WingProofs.Gen.SecurityFetchPolicy

private theorem u8_forall_fin (p : UInt8 → Bool)
    (h : ∀ hi : Fin 16, ∀ lo : Fin 16, p (UInt8.ofNat (hi.val * 16 + lo.val)) = true)
    (b : UInt8) : p b = true := by
  have hlt : b.toNat < 256 := b.toBitVec.isLt
  have hb : UInt8.ofNat ((b.toNat / 16) * 16 + b.toNat % 16) = b := by
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change ((b.toNat / 16) * 16 + b.toNat % 16) % 256 = b.toNat
    rw [show (b.toNat / 16) * 16 + b.toNat % 16 = b.toNat by omega, Nat.mod_eq_of_lt hlt]
  rw [← hb]; exact h ⟨b.toNat / 16, by omega⟩ ⟨b.toNat % 16, by omega⟩

private def isSfKeyCharSpec (b : UInt8) : Bool :=
  ((97 ≤ b.toNat) && (b.toNat ≤ 122)) ||
  ((48 ≤ b.toNat) && (b.toNat ≤ 57)) ||
  (b == 95) || (b == 45) || (b == 46) || (b == 42)

private theorem sf_key_char_eq (b : UInt8) :
    ((((((is_ascii_lower b) || (is_ascii_digit b)) || (b == 95)) || (b == 45)) || (b == 46)) || (b == 42)) =
      isSfKeyCharSpec b := by
  have h := u8_forall_fin (fun x =>
    ((((((is_ascii_lower x) || (is_ascii_digit x)) || (x == 95)) || (x == 45)) || (x == 46)) || (x == 42)) ==
      isSfKeyCharSpec x) (by decide) b
  exact beq_iff_eq.mp h

-- Exact RFC 8941 §3.3.6 Structured Field Boolean check: total and returns `.ok true` iff
-- `val = "?0"` or `val = "?1"`.
theorem is_valid_sf_bool_exact (val : Array UInt8) (hsz : val.size < 2 ^ 63) :
    is_valid_sf_bool val = .ok (decide (val = #[63, 48] ∨ val = #[63, 49])) := by
  unfold is_valid_sf_bool
  have hlen : (Hiss.len val).toInt = (val.size : Int) := Hiss.int64_len_toInt val hsz
  by_cases hs2 : val.size = 2
  · have hveq : val = #[val[0], val[1]] := by
      apply Array.ext
      · simp [hs2]
      · intro i hi1 hi2
        have hlt : i < 2 := by simp at hi2; exact hi2
        match i with
        | 0 => rfl
        | 1 => rfl
    have hl2 : Hiss.len val = 2 := by
      apply Int64.toBitVec_inj.mp; apply BitVec.eq_of_toInt_eq
      change (Hiss.len val).toInt = (2 : Int64).toInt
      rw [hlen]; change (val.size : Int) = 2; omega
    have hg0 : Hiss.get val 0 = .ok val[0] := by
      rw [Hiss.get_of_bounds val 0 (by decide) (by change (0 : Int).toNat < _; omega)]; rfl
    have hg1 : Hiss.get val 1 = .ok val[1] := by
      rw [Hiss.get_of_bounds val 1 (by decide) (by change (1 : Int).toNat < _; omega)]; rfl
    simp only [hl2, beq_self_eq_true, ↓reduceIte, hg0, bind, Except.bind, pure, Except.pure]
    by_cases h0 : val[0] = 63
    · simp only [h0, beq_self_eq_true, ↓reduceIte, hg1]
      by_cases h10 : val[1] = 48
      · have hv : val = #[63, 48] := by rw [hveq, h0, h10]
        rw [h10]
        simp only [beq_self_eq_true, ↓reduceIte, hv, true_or, decide_true]
      · by_cases h11 : val[1] = 49
        · have hv : val = #[63, 49] := by rw [hveq, h0, h11]
          rw [h11]
          simp only [show ((49 : UInt8) == 48) = false from rfl, Bool.false_eq_true, ↓reduceIte,
            beq_self_eq_true, hv, or_true, decide_true]
        · have hne : ¬(val = #[63, 48] ∨ val = #[63, 49]) := by
            rintro (heq | heq)
            · subst heq; exact h10 rfl
            · subst heq; exact h11 rfl
          simp only [beq_false_of_ne h10, beq_false_of_ne h11, Bool.false_eq_true, ↓reduceIte,
            decide_eq_false hne]
    · have hne : ¬(val = #[63, 48] ∨ val = #[63, 49]) := by
        rintro (heq | heq) <;> (subst heq; exact h0 rfl)
      simp only [beq_false_of_ne h0, Bool.false_eq_true, ↓reduceIte, decide_eq_false hne]
  · have hnl2 : (Hiss.len val == 2) = false := by
      apply beq_false_of_ne; intro h; have := congrArg Int64.toInt h
      rw [hlen] at this; change (val.size : Int) = 2 at this; omega
    have hne : ¬(val = #[63, 48] ∨ val = #[63, 49]) := by
      rintro (heq | heq) <;> (subst heq; exact hs2 rfl)
    simp only [hnl2, Bool.false_eq_true, ↓reduceIte, bind, Except.bind, pure, Except.pure,
      decide_eq_false hne]

-- `is_valid_sf_param_key` rejects empty keys.
theorem is_valid_sf_param_key_rejects_empty :
    is_valid_sf_param_key #[] = .ok false := by
  decide

private theorem sf_param_key_loop_exact (l : List UInt8) :
    (do
      for b in l do
        let ok := (((((is_ascii_lower b) || (is_ascii_digit b)) || (b == 95)) || (b == 45)) || (b == 46)) || (b == 42)
        if !(ok) then
          return false
      return true : Res Bool) =
    .ok (decide (∀ b ∈ l, isSfKeyCharSpec b = true)) := by
  induction l with
  | nil => simp [List.forIn_nil, bind, Except.bind, pure, Except.pure]
  | cons x xs ih =>
    cases hx : isSfKeyCharSpec x
    · have hcx : ((((((is_ascii_lower x) || (is_ascii_digit x)) || (x == 95)) || (x == 45)) || (x == 46)) || (x == 42)) = false := by
        rw [sf_key_char_eq]; exact hx
      have hnot : ¬(∀ b ∈ x :: xs, isSfKeyCharSpec b = true) := by
        intro hall; have := hall x (List.mem_cons_self ..); rw [hx] at this; exact Bool.noConfusion this
      simp only [List.forIn_cons, hcx, Bool.not_false, ↓reduceIte, bind, Except.bind, pure, Except.pure,
        decide_eq_false hnot]
    · have hcx : ((((((is_ascii_lower x) || (is_ascii_digit x)) || (x == 95)) || (x == 45)) || (x == 46)) || (x == 42)) = true := by
        rw [sf_key_char_eq]; exact hx
      have heq : (∀ b ∈ x :: xs, isSfKeyCharSpec b = true) ↔ (∀ b ∈ xs, isSfKeyCharSpec b = true) := by
        constructor
        · intro hall b hb; exact hall b (List.mem_cons_of_mem x hb)
        · intro hall b hb; rcases List.mem_cons.mp hb with rfl | hmem
          · exact hx
          · exact hall b hmem
      have hstep :
          (do
            for b in x :: xs do
              let ok := (((((is_ascii_lower b) || (is_ascii_digit b)) || (b == 95)) || (b == 45)) || (b == 46)) || (b == 42)
              if !(ok) then
                return false
            return true : Res Bool) =
          (do
            for b in xs do
              let ok := (((((is_ascii_lower b) || (is_ascii_digit b)) || (b == 95)) || (b == 45)) || (b == 46)) || (b == 42)
              if !(ok) then
                return false
            return true : Res Bool) := by
        simp only [List.forIn_cons, hcx, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
          bind, Except.bind, pure, Except.pure]
      rw [hstep, ih]
      congr 1
      by_cases hxs : ∀ b ∈ xs, isSfKeyCharSpec b = true
      · exact (decide_eq_true hxs).trans (decide_eq_true (heq.mpr hxs)).symm
      · exact (decide_eq_false hxs).trans (decide_eq_false (fun h => hxs (heq.mp h))).symm

-- Exact RFC 8941 §3.1.2 parameter key specification for all non-empty keys.
theorem is_valid_sf_param_key_nonempty_exact (key : Array UInt8)
    (hge : 1 ≤ key.size) (hsz : key.size < 2 ^ 63) :
    is_valid_sf_param_key key =
      .ok (decide ((is_ascii_lower key[0] = true ∨ key[0] = 42) ∧
        ∀ b ∈ key.toList, isSfKeyCharSpec b = true)) := by
  unfold is_valid_sf_param_key
  have hlen : (Hiss.len key).toInt = (key.size : Int) := Hiss.int64_len_toInt key hsz
  have hpos : decide (Hiss.len key > 0) = true := by
    rw [decide_eq_true_eq]; exact Int64.lt_iff_toInt_lt.mpr (by rw [hlen]; change (0 : Int) < _; omega)
  have hg0 : Hiss.get key 0 = .ok key[0] := by
    rw [Hiss.get_of_bounds key 0 (by decide) (by change (0 : Int).toNat < _; omega)]; rfl
  simp only [hpos, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hg0, bind, Except.bind, pure, Except.pure]
  by_cases hfirst : is_ascii_lower key[0] = true ∨ key[0] = 42
  · have hfb : (is_ascii_lower key[0] || (key[0] == 42)) = true := by
      rcases hfirst with h1 | h2
      · simp [h1]
      · simp [h2]
    simp only [hfb, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    rw [← Array.forIn_toList (m := Res)]
    have hloop := sf_param_key_loop_exact key.toList
    simp only [bind, Except.bind, pure, Except.pure] at hloop
    rw [hloop]
    congr 1
    by_cases hall : ∀ b ∈ key.toList, isSfKeyCharSpec b = true
    · exact (decide_eq_true hall).trans (decide_eq_true ⟨hfirst, hall⟩).symm
    · exact (decide_eq_false hall).trans (decide_eq_false (fun h => hall h.2)).symm
  · have hfb : (is_ascii_lower key[0] || (key[0] == 42)) = false := by
      cases hc : (is_ascii_lower key[0] || (key[0] == 42))
      · rfl
      · exfalso; simp only [Bool.or_eq_true, beq_iff_eq] at hc; exact hfirst hc
    have hfail : ¬((is_ascii_lower key[0] = true ∨ key[0] = 42) ∧
        ∀ b ∈ key.toList, isSfKeyCharSpec b = true) := fun h => hfirst h.1
    simp only [hfb, Bool.not_false, ↓reduceIte, decide_eq_false hfail]

-- `is_tchar` is total across all 256 `UInt8` values.
set_option maxRecDepth 2048 in
theorem is_tchar_total (b : UInt8) :
    ∃ r : Bool, is_tchar b = .ok r := by
  have h := u8_forall_fin (fun x =>
    match is_tchar x with | .ok _ => true | .error _ => false) (by decide) b
  cases heq : is_tchar b with
  | ok r => exact ⟨r, rfl⟩
  | error e => rw [heq] at h; exact Bool.noConfusion h

-- `is_valid_sf_quoted_val` rejects empty and 1-byte strings.
theorem is_valid_sf_quoted_val_rejects_short (val : Array UInt8)
    (hshort : val.size < 2) :
    is_valid_sf_quoted_val val = .ok false := by
  unfold is_valid_sf_quoted_val
  have hlen : (Hiss.len val).toInt = (val.size : Int) := Hiss.int64_len_toInt val (by omega)
  have hlt : decide (Hiss.len val ≥ 2) = false := by
    rw [decide_eq_false_iff_not]; intro h
    have := Int64.le_iff_toInt_le.mp h; rw [hlen] at this; change (2 : Int) ≤ _ at this; omega
  simp [hlt, pure, Except.pure]

-- `is_valid_sf_binary` rejects strings shorter than 2 bytes.
theorem is_valid_sf_binary_rejects_short (val : Array UInt8) (hshort : val.size < 2) :
    is_valid_sf_binary val = .ok false := by
  unfold is_valid_sf_binary
  have hlen : (Hiss.len val).toInt = (val.size : Int) := Hiss.int64_len_toInt val (by omega)
  have hlt : ¬(Hiss.len val ≥ 2) := by
    intro h; have := Int64.le_iff_toInt_le.mp h; rw [hlen] at this; change (2 : Int) ≤ _ at this; omega
  simp only [hlt, ↓reduceIte, bind, Except.bind, pure, Except.pure, Bool.false_eq_true, Bool.not_false]

-- `is_valid_origin_port` rejects empty strings and strings longer than 5 digits.
theorem is_valid_origin_port_rejects_bad_len (s : Array UInt8)
    (hsz : s.size < 2 ^ 63) (hbad : s.size = 0 ∨ 6 ≤ s.size) :
    is_valid_origin_port s = false := by
  unfold is_valid_origin_port
  dsimp only [Id.run, pure, Pure.pure]
  have hlen : (Hiss.len s).toInt = (s.size : Int) := Hiss.int64_len_toInt s hsz
  have hnot : (decide (Hiss.len s > 0) && decide (Hiss.len s ≤ 5)) = false := by
    cases hc : (decide (Hiss.len s > 0) && decide (Hiss.len s ≤ 5))
    · rfl
    · exfalso; simp only [Bool.and_eq_true, decide_eq_true_eq] at hc
      have h1 := Int64.lt_iff_toInt_lt.mp hc.1
      have h2 := Int64.le_iff_toInt_le.mp hc.2
      have h0v : (0 : Int64).toInt = 0 := rfl
      have h5v : (5 : Int64).toInt = 5 := rfl
      omega
  simp [hnot]

#guard is_valid_sf_bool "?0".toUTF8.data == .ok true
#guard is_valid_sf_bool "?1".toUTF8.data == .ok true
#guard is_valid_sf_bool "?2".toUTF8.data == .ok false
#guard is_valid_sf_param_key "foo-bar_1".toUTF8.data == .ok true
#guard is_valid_sf_param_key "Foo".toUTF8.data == .ok false
#guard is_valid_sf_quoted_val "\"hello \\\"world\\\"\"".toUTF8.data == .ok true
#guard is_valid_sf_quoted_val "\"unclosed\\\"".toUTF8.data == .ok false
#guard is_valid_sf_binary "::".toUTF8.data == .ok true
#guard is_valid_sf_binary ":AA==:".toUTF8.data == .ok true
#guard is_valid_sf_binary ":A===:".toUTF8.data == .ok false
#guard is_valid_origin_port "443".toUTF8.data == true
#guard is_valid_origin_port "0".toUTF8.data == false
#guard is_valid_origin_port "65536".toUTF8.data == false
#guard strip_default_origin_port "example.com:443".toUTF8.data true == .ok "example.com".toUTF8.data
#guard strip_default_origin_port "example.com:80".toUTF8.data false == .ok "example.com".toUTF8.data
#guard strip_default_origin_port "example.com:80".toUTF8.data true == .ok "example.com:80".toUTF8.data

end WingProofs.SecurityFetchPolicyProps

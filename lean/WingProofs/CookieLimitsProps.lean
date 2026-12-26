-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Pure-kernel formal proofs over `WingProofs.Gen.CookieLimits`
-- (translated from goose-wing/cookie/limits.goose, RFC 6265 §4.1.1).
import Hiss
import WingProofs.Gen.CookieLimits

namespace WingProofs.CookieLimitsProps

open Hiss
open WingProofs.Gen.CookieLimits

theorem is_cookie_octet_iff (b : UInt8) :
    is_cookie_octet b = true ↔
      0x21 ≤ b.toNat ∧ b.toNat ≤ 0x7E ∧ b ≠ 34 ∧ b ≠ 44 ∧ b ≠ 59 ∧ b ≠ 92 := by
  unfold is_cookie_octet is_ascii_vchar
  simp only [Id.run, pure, Pure.pure]
  have h21 : (0x21 : UInt8).toNat = 0x21 := rfl
  have h7e : (0x7E : UInt8).toNat = 0x7E := rfl
  by_cases hv : (b >= 0x21) && (b <= 0x7E)
  · simp only [hv, Bool.not_true, Bool.false_eq_true, ite_false, Bool.and_eq_true, bne_iff_ne]
    simp only [Bool.and_eq_true, decide_eq_true_eq, ge_iff_le, UInt8.le_iff_toNat_le, h21, h7e] at hv
    exact ⟨fun ⟨⟨⟨h1, h2⟩, h3⟩, h4⟩ => ⟨hv.1, hv.2, h1, h2, h3, h4⟩,
           fun ⟨_, _, h1, h2, h3, h4⟩ => ⟨⟨⟨h1, h2⟩, h3⟩, h4⟩⟩
  · simp only [hv, Bool.not_false, ite_true, Bool.false_eq_true, false_iff]
    intro ⟨h1, h2, _⟩
    apply hv
    simp only [Bool.and_eq_true, decide_eq_true_eq, ge_iff_le, UInt8.le_iff_toNat_le, h21, h7e]
    exact ⟨h1, h2⟩

theorem has_prohibited_ctl_empty_false :
    has_prohibited_ctl #[] = false := by
  decide

theorem has_prohibited_ctl_detects_ctl_and_del (s : Array UInt8) (b : UInt8)
    (hmem : b ∈ s.toList)
    (hctl : b ≤ 0x08 ∨ (0x0A ≤ b ∧ b ≤ 0x1F) ∨ b = 0x7F) :
    has_prohibited_ctl s = true := by
  unfold has_prohibited_ctl
  have hloop : ∀ (xs : List UInt8),
      (∃ x ∈ xs, (((x <= 0x08) || ((x >= 0x0A) && (x <= 0x1F))) || (x == 0x7F)) = true) →
      ForIn.forIn (m := Id) xs ((none : Option Bool), ()) (fun x _ =>
        if (((x <= 0x08) || ((x >= 0x0A) && (x <= 0x1F))) || (x == 0x7F))
        then pure (ForInStep.done (some true, ()))
        else pure (ForInStep.yield (none, ()))) = pure (some true, ()) := by
    intro xs hex
    induction xs with
    | nil => rcases hex with ⟨_, h, _⟩; cases h
    | cons y ys ih =>
      cases hy : (((y <= 0x08) || ((y >= 0x0A) && (y <= 0x1F))) || (y == 0x7F))
      · simp only [List.forIn_cons, hy, Bool.false_eq_true, ite_false]
        apply ih
        rcases hex with ⟨x, hx, hfx⟩
        rcases List.mem_cons.mp hx with rfl | hm'
        · rw [hy] at hfx; cases hfx
        · exact ⟨x, hm', hfx⟩
      · simp only [List.forIn_cons, hy, ite_true]; rfl
  have hb : (((b <= 0x08) || ((b >= 0x0A) && (b <= 0x1F))) || (b == 0x7F)) = true := by
    rcases hctl with h1 | ⟨h2, h3⟩ | rfl <;> simp [*]
  rw [← Array.forIn_toList, hloop s.toList ⟨b, hmem, hb⟩]
  rfl

theorem has_prohibited_ctl_allows_htab :
    has_prohibited_ctl #[9, 32, 65, 126] = false ∧
    has_prohibited_ctl #[13] = true ∧
    has_prohibited_ctl #[10] = true ∧
    has_prohibited_ctl #[0] = true ∧
    has_prohibited_ctl #[0x7F] = true := by
  decide

set_option maxRecDepth 2000 in
theorem is_tchar_never_errors (b : UInt8) :
    ∃ r, is_tchar b = .ok r := by
  unfold is_tchar
  have hsz : TCHAR_LUT.size = 256 := rfl
  have hc := cast_u8_i64_toInt b
  have hlt : b.toNat < 256 := b.toBitVec.isLt
  exact ⟨_, Hiss.get_of_bounds TCHAR_LUT (Hiss.cast b : Int64) (by omega) (by omega)⟩

set_option maxRecDepth 2000 in
theorem is_valid_cookie_name_and_val_vectors :
    is_valid_cookie_name "session_id".toUTF8.data = .ok true ∧
    is_valid_cookie_name "bad;name".toUTF8.data = .ok false ∧
    is_valid_cookie_name "bad=name".toUTF8.data = .ok false ∧
    is_valid_cookie_val "abc123".toUTF8.data = .ok true ∧
    is_valid_cookie_val "\"abc123\"".toUTF8.data = .ok true ∧
    is_valid_cookie_val "a;b".toUTF8.data = .ok false ∧
    is_valid_cookie_val "a,b".toUTF8.data = .ok false ∧
    is_valid_cookie_val "\"unclosed".toUTF8.data = .ok false := by
  decide

end WingProofs.CookieLimitsProps

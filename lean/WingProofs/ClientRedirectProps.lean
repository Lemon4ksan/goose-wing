-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.ClientRedirect` (generated from client/internal.goose).
-- Covers injective redirect error serialization and W3C Referrer Policy security invariants
-- (HTTPS→HTTP downgrade stripping, cross-origin truncation, and NoReferrer / UnsafeUrl bounds).
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.ClientRedirect

namespace WingProofs.ClientRedirectProps

open Hiss
open WingProofs.Gen.ClientRedirect

#guard should_drop_referrer ReferrerPolicy.NoReferrer { is_cross_origin := false, is_downgrade := false } == true
#guard should_drop_referrer ReferrerPolicy.UnsafeUrl { is_cross_origin := true, is_downgrade := true } == false
#guard should_drop_referrer ReferrerPolicy.StrictOriginWhenCrossOrigin { is_cross_origin := false, is_downgrade := true } == true
#guard should_drop_referrer ReferrerPolicy.SameOrigin { is_cross_origin := true, is_downgrade := false } == true
#guard is_origin_only_referrer ReferrerPolicy.Origin false == true
#guard is_origin_only_referrer ReferrerPolicy.StrictOriginWhenCrossOrigin true == true
#guard is_origin_only_referrer ReferrerPolicy.StrictOriginWhenCrossOrigin false == false

-- Every `RedirectError` variant serializes to a distinct non-empty diagnostic token.
theorem redirect_error_to_string_injective (a b : RedirectError)
    (h : redirect_error_to_string a = redirect_error_to_string b) : a = b := by
  cases a <;> cases b <;> first | rfl | exact absurd h (by decide)

theorem redirect_error_to_string_nonempty (e : RedirectError) :
    0 < (redirect_error_to_string e).size := by
  cases e <;> decide

-- W3C Referrer Policy: `NoReferrer` ALWAYS drops; `UnsafeUrl`/`Origin`/`OriginWhenCrossOrigin` NEVER drop.
theorem should_drop_referrer_extremes (opts : RedirectReferrerOptions) :
    should_drop_referrer ReferrerPolicy.NoReferrer opts = true ∧
    should_drop_referrer ReferrerPolicy.UnsafeUrl opts = false ∧
    should_drop_referrer ReferrerPolicy.Origin opts = false ∧
    should_drop_referrer ReferrerPolicy.OriginWhenCrossOrigin opts = false := by
  rcases opts with ⟨co, dg⟩
  cases co <;> cases dg <;> decide

-- W3C Referrer Policy §8.3: HTTPS→HTTP downgrade ALWAYS drops under strict/default policies.
theorem should_drop_referrer_on_downgrade (p : ReferrerPolicy) (co : Bool)
    (hp : p = ReferrerPolicy.NoReferrer ∨ p = ReferrerPolicy.NoReferrerWhenDowngrade ∨
      p = ReferrerPolicy.StrictOrigin ∨ p = ReferrerPolicy.StrictOriginWhenCrossOrigin) :
    should_drop_referrer p { is_cross_origin := co, is_downgrade := true } = true := by
  rcases hp with rfl | rfl | rfl | rfl <;> cases co <;> decide

-- Cross-origin `SameOrigin` policy strictly drops the Referer header.
theorem should_drop_referrer_same_origin_iff (opts : RedirectReferrerOptions) :
    should_drop_referrer ReferrerPolicy.SameOrigin opts = opts.is_cross_origin := by
  rcases opts with ⟨co, dg⟩
  cases co <;> cases dg <;> decide

-- Exact characterization of origin-only referrer truncation across all 8 W3C policies.
theorem is_origin_only_referrer_iff (p : ReferrerPolicy) (co : Bool) :
    is_origin_only_referrer p co = true ↔
      p = ReferrerPolicy.Origin ∨
      p = ReferrerPolicy.StrictOrigin ∨
      (co = true ∧ (p = ReferrerPolicy.OriginWhenCrossOrigin ∨
        p = ReferrerPolicy.StrictOriginWhenCrossOrigin)) := by
  cases p <;> cases co <;> decide

-- Non-payload header lengths outside `{2, 6, 7, 8, 11, 12, 13, 14, 16, 17, 19}` are NEVER stripped.
theorem redirect_payload_header_preserves_unlisted_len (name : Array UInt8)
    (hsz : name.size < 2 ^ 63)
    (hn : name.size ∉ ([2, 6, 7, 8, 11, 12, 13, 14, 16, 17, 19] : List Nat)) :
    is_redirect_rewritten_payload_header name = .ok false := by
  have hlen := Hiss.int64_len_toInt name hsz
  simp only [List.mem_cons, List.not_mem_nil, or_false, not_or] at hn
  rcases hn with ⟨h2, h6, h7, h8, h11, h12, h13, h14, h16, h17, h19⟩
  have hne : ∀ (k : Int64) (kn : Nat), k.toInt = (kn : Int) → name.size ≠ kn → Hiss.len name ≠ k := by
    intro k kn hk hne he
    have := congrArg Int64.toInt he
    omega
  have e2 := beq_false_of_ne (hne 2 2 rfl h2)
  have e6 := beq_false_of_ne (hne 6 6 rfl h6)
  have e7 := beq_false_of_ne (hne 7 7 rfl h7)
  have e8 := beq_false_of_ne (hne 8 8 rfl h8)
  have e11 := beq_false_of_ne (hne 11 11 rfl h11)
  have e12 := beq_false_of_ne (hne 12 12 rfl h12)
  have e13 := beq_false_of_ne (hne 13 13 rfl h13)
  have e14 := beq_false_of_ne (hne 14 14 rfl h14)
  have e16 := beq_false_of_ne (hne 16 16 rfl h16)
  have e17 := beq_false_of_ne (hne 17 17 rfl h17)
  have e19 := beq_false_of_ne (hne 19 19 rfl h19)
  unfold is_redirect_rewritten_payload_header is_payload_or_conditional_header eq_ascii_fold
  simp only [e2, e6, e7, e8, e11, e12, e13, e14, e16, e17, e19,
    show Hiss.len (#[99, 111, 110, 116, 101, 110, 116, 45, 100, 105, 103, 101, 115, 116] : Array UInt8) = 14 from rfl,
    show Hiss.len (#[114, 101, 112, 114, 45, 100, 105, 103, 101, 115, 116] : Array UInt8) = 11 from rfl,
    show Hiss.len (#[99, 111, 110, 116, 101, 110, 116, 45, 114, 97, 110, 103, 101] : Array UInt8) = 13 from rfl,
    show Hiss.len (#[116, 114, 97, 105, 108, 101, 114] : Array UInt8) = 7 from rfl,
    Bool.false_eq_true, Bool.not_false, ↓reduceIte, bind, Except.bind, pure, Except.pure]

end WingProofs.ClientRedirectProps

-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Pure-kernel formal proofs over `WingProofs.Gen.CookiePolicy`
-- (translated from goose-wing/cookie/policy.goose, RFC 6265bis SameSite enforcement).
import Hiss
import WingProofs.Gen.CookiePolicy

namespace WingProofs.CookiePolicyProps

open Hiss
open WingProofs.Gen.CookiePolicy

theorem is_in_lax_allowing_unsafe_window_explicit_samesite_false
    (c : CanonicalCookie) (now_us : Int64)
    (hexp : c.same_site = SameSite.Lax ∨ c.same_site = SameSite.Strict ∨ c.same_site = SameSite.None) :
    is_in_lax_allowing_unsafe_window c now_us = false := by
  unfold is_in_lax_allowing_unsafe_window
  rcases hexp with h | h | h <;> simp [Id.run, pure, Pure.pure, h]

/-- RFC 6265bis §5.4.7: Complete SameSite sendability matrix. -/
theorem is_sendable_for_samesite_same_site_always_true
    (c : CanonicalCookie) (acc : AccessOptions) (now_us : Int64)
    (hss : acc.is_same_site = true) :
    is_sendable_for_samesite c acc now_us = true := by
  unfold is_sendable_for_samesite
  simp [Id.run, pure, Pure.pure, hss]

theorem is_sendable_for_samesite_cross_site_strict_always_false
    (c : CanonicalCookie) (acc : AccessOptions) (now_us : Int64)
    (hcs : acc.is_same_site = false) (hst : c.same_site = SameSite.Strict) :
    is_sendable_for_samesite c acc now_us = false := by
  unfold is_sendable_for_samesite
  cases acc.is_top_level_navigation <;> simp [Id.run, pure, Pure.pure, hcs, hst]

theorem is_sendable_for_samesite_cross_site_subresource_only_none
    (c : CanonicalCookie) (acc : AccessOptions) (now_us : Int64)
    (hcs : acc.is_same_site = false) (hsub : acc.is_top_level_navigation = false) :
    is_sendable_for_samesite c acc now_us = (c.same_site == SameSite.None) := by
  unfold is_sendable_for_samesite
  simp [Id.run, pure, Pure.pure, hcs, hsub]

theorem is_sendable_for_samesite_cross_site_top_level_lax
    (c : CanonicalCookie) (acc : AccessOptions) (now_us : Int64)
    (hcs : acc.is_same_site = false) (htop : acc.is_top_level_navigation = true)
    (hlax : c.same_site = SameSite.Lax ∨ c.same_site = SameSite.Default ∨ c.same_site = SameSite.Unknown) :
    is_sendable_for_samesite c acc now_us = acc.is_safe_method := by
  unfold is_sendable_for_samesite
  rcases hlax with h | h | h <;> simp [Id.run, pure, Pure.pure, hcs, htop, h]

theorem is_sendable_for_samesite_none_always_true
    (c : CanonicalCookie) (acc : AccessOptions) (now_us : Int64)
    (hnone : c.same_site = SameSite.None) :
    is_sendable_for_samesite c acc now_us = true := by
  unfold is_sendable_for_samesite
  cases acc.is_same_site <;> cases acc.is_top_level_navigation <;>
    simp [Id.run, pure, Pure.pure, hnone]

/-- RFC 6265bis §5.6: `SameSite=None` over an insecure channel is ALWAYS rejected with
`EXCLUDE_SAMESITE_NONE_INSECURE`. -/
theorem can_set_for_context_none_insecure_rejected
    (c : CanonicalCookie) (ctx : SameSiteCookieContext) (opts : InclusionOptions)
    (hnone : c.same_site = SameSite.None) (hins : opts.is_secure_channel = false) :
    can_set_for_context c ctx opts = (EXCLUDE_SAMESITE_NONE_INSECURE, false) := by
  unfold can_set_for_context
  simp [Id.run, pure, Pure.pure, hnone, hins]

theorem can_set_for_context_cross_site_strict_lax_default_rejected
    (c : CanonicalCookie) (ctx : SameSiteCookieContext) (opts : InclusionOptions)
    (hcs : ctx.context_type = SameSiteContextType.CrossSite) :
    (c.same_site = SameSite.Strict → can_set_for_context c ctx opts = (EXCLUDE_SAMESITE_STRICT, false)) ∧
    (c.same_site = SameSite.Lax → can_set_for_context c ctx opts = (EXCLUDE_SAMESITE_LAX, false)) ∧
    (c.same_site = SameSite.Default →
      can_set_for_context c ctx opts = (EXCLUDE_SAMESITE_UNSPECIFIED_TREATED_AS_LAX, false)) := by
  unfold can_set_for_context
  refine ⟨?_, ?_, ?_⟩
  · intro h; simp [Id.run, pure, Pure.pure, hcs, h]
  · intro h; simp [Id.run, pure, Pure.pure, hcs, h]
  · intro h; simp [Id.run, pure, Pure.pure, hcs, h]

theorem can_set_for_context_same_site_allowed
    (c : CanonicalCookie) (ctx : SameSiteCookieContext) (opts : InclusionOptions)
    (hss : ctx.context_type ≠ SameSiteContextType.CrossSite)
    (hsec : c.same_site ≠ SameSite.None ∨ opts.is_secure_channel = true) :
    can_set_for_context c ctx opts = (EXCLUDE_UNKNOWN, true) := by
  unfold can_set_for_context
  have hncs : (ctx.context_type == SameSiteContextType.CrossSite) = false := beq_false_of_ne hss
  rcases hsec with hne | hsc
  · simp [Id.run, pure, Pure.pure, beq_false_of_ne hne, hncs]
  · simp [Id.run, pure, Pure.pure, hsc, hncs]

theorem null_site_for_cookies_spec :
    null_site_for_cookies.is_null = true ∧ null_site_for_cookies.schemefully_same = false := by
  decide

end WingProofs.CookiePolicyProps

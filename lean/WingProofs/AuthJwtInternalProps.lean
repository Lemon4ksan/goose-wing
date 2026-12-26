-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import WingProofs.Gen.AuthJwtInternal

/-!
Pure-kernel formal proofs for `auth/jwt_internal.goose` (`WingProofs.Gen.AuthJwtInternal`).

Proves stack-allocation budget guards for JWT JSON serialization:
- `jwt_fits_stack_4096` exact conjunction iff over `JWT_JSON_STACK_CAP` (2048) and
  `JWT_COMBINED_STACK_CAP` (2400).
- Fail-closed rejection whenever header estimate exceeds 2048, claims estimate exceeds 2048,
  or combined saturating sum exceeds 2400.
- Exact closed-form estimates for empty `crit` headers and simple (single-`aud`, no custom claims)
  claims payloads.
-/

namespace WingProofs.AuthJwtInternalProps

open Hiss
open WingProofs.Gen.AuthJwtInternal

-- Exact characterization of `jwt_fits_stack_4096`.
theorem jwt_fits_stack_4096_iff (header : JwtHeader) (claims : JwtClaims) :
    jwt_fits_stack_4096 header claims = true ↔
      max_jwt_header_json_len header ≤ JWT_JSON_STACK_CAP ∧
      max_jwt_claims_json_len claims ≤ JWT_JSON_STACK_CAP ∧
      add_sat_i64 (max_jwt_header_json_len header) (max_jwt_claims_json_len claims) ≤
        JWT_COMBINED_STACK_CAP := by
  unfold jwt_fits_stack_4096
  dsimp only [Id.run, pure, Pure.pure]
  simp only [Bool.and_eq_true, decide_eq_true_eq]
  exact ⟨fun h => ⟨h.1.1, h.1.2, h.2⟩, fun h => ⟨⟨h.1, h.2.1⟩, h.2.2⟩⟩

-- Any header exceeding `JWT_JSON_STACK_CAP` (2048 bytes) fails `jwt_fits_stack_4096`.
theorem jwt_fits_stack_4096_rejects_large_header (header : JwtHeader) (claims : JwtClaims)
    (hbig : JWT_JSON_STACK_CAP < max_jwt_header_json_len header) :
    jwt_fits_stack_4096 header claims = false := by
  cases hc : jwt_fits_stack_4096 header claims
  · rfl
  · exact absurd ((jwt_fits_stack_4096_iff header claims).mp hc).1 (Int64.not_le.mpr hbig)

-- Any claims exceeding `JWT_JSON_STACK_CAP` (2048 bytes) fails `jwt_fits_stack_4096`.
theorem jwt_fits_stack_4096_rejects_large_claims (header : JwtHeader) (claims : JwtClaims)
    (hbig : JWT_JSON_STACK_CAP < max_jwt_claims_json_len claims) :
    jwt_fits_stack_4096 header claims = false := by
  cases hc : jwt_fits_stack_4096 header claims
  · rfl
  · exact absurd ((jwt_fits_stack_4096_iff header claims).mp hc).2.1 (Int64.not_le.mpr hbig)

-- Any pair whose combined saturating size exceeds `JWT_COMBINED_STACK_CAP` (2400 bytes) fails.
theorem jwt_fits_stack_4096_rejects_combined_overflow (header : JwtHeader) (claims : JwtClaims)
    (hbig : JWT_COMBINED_STACK_CAP <
      add_sat_i64 (max_jwt_header_json_len header) (max_jwt_claims_json_len claims)) :
    jwt_fits_stack_4096 header claims = false := by
  cases hc : jwt_fits_stack_4096 header claims
  · rfl
  · exact absurd ((jwt_fits_stack_4096_iff header claims).mp hc).2.2 (Int64.not_le.mpr hbig)

-- Closed-form header estimate when `crit` is empty.
theorem max_jwt_header_json_len_no_crit (header : JwtHeader) (hcrit : header.crit = #[]) :
    max_jwt_header_json_len header =
      add_sat_i64 96 (mul_sat_i64
        (add_sat_i64 (Hiss.len header.typ) (add_sat_i64 (Hiss.len header.kid) (Hiss.len header.cty))) 6) := by
  unfold max_jwt_header_json_len
  rw [hcrit]
  simp only [← Array.forIn_toList (m := Id), List.forIn_nil,
    Id.run, bind, pure, Pure.pure]

-- Closed-form claims estimate when `audiences` and `custom_claims` are empty.
theorem max_jwt_claims_json_len_simple (claims : JwtClaims)
    (hauds : claims.audiences = #[]) (hcustom : claims.custom_claims = #[]) :
    max_jwt_claims_json_len claims =
      add_sat_i64 192 (mul_sat_i64
        (add_sat_i64
          (add_sat_i64 (Hiss.len claims.iss) (add_sat_i64 (Hiss.len claims.sub) (Hiss.len claims.jti)))
          (Hiss.len claims.aud)) 6) := by
  unfold max_jwt_claims_json_len
  rw [hauds, hcustom]
  have hlen0 : ¬(Hiss.len (#[] : Array (Array UInt8)) > 0) := by decide
  simp only [hlen0, ↓reduceIte,
    ← Array.forIn_toList (m := Id), List.forIn_nil,
    Id.run, bind, pure, Pure.pure]

#guard max_jwt_header_json_len ({ } : JwtHeader) == 114
#guard max_jwt_claims_json_len ({ } : JwtClaims) == 192
#guard jwt_fits_stack_4096 ({ } : JwtHeader) ({ } : JwtClaims) == true
#guard jwt_fits_stack_4096 ({ kid := Array.replicate 400 65 } : JwtHeader) ({ } : JwtClaims) == false
#guard jwt_fits_stack_4096 ({ } : JwtHeader) ({ sub := Array.replicate 400 65 } : JwtClaims) == false

end WingProofs.AuthJwtInternalProps

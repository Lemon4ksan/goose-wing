-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.AuthJwt` (generated from auth/jwt_core.goose).
-- Covers RFC 7515/7519/8725 JWT algorithm confusion defense, exp/nbf leeway bounds, and framing.
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.AuthJwt

namespace WingProofs.AuthJwtProps

open Hiss
open WingProofs.Gen.AuthJwt

#guard parse_jwt_alg #[110, 111, 110, 101] == JwtAlg.None
#guard parse_jwt_alg #[69, 100, 68, 83, 65] == JwtAlg.EdDSA
#guard parse_jwt_alg #[69, 83, 50, 53, 54] == JwtAlg.ES256
#guard parse_jwt_alg #[82, 83, 50, 53, 54] == JwtAlg.RS256
#guard parse_jwt_alg #[78, 79, 78, 69] == JwtAlg.Unknown -- case-sensitive "NONE" rejected
#guard verify_jwt_algorithm JwtAlg.None JwtAlg.HS256 false == JwtError.UnsupportedAlgorithm
#guard verify_jwt_algorithm JwtAlg.None JwtAlg.None false == JwtError.UnsupportedAlgorithm
#guard verify_jwt_algorithm JwtAlg.None JwtAlg.None true == JwtError.None
#guard verify_jwt_algorithm JwtAlg.HS256 JwtAlg.RS256 false == JwtError.AlgorithmMismatch
#guard verify_jwt_algorithm JwtAlg.EdDSA JwtAlg.EdDSA false == JwtError.None
#guard validate_jwt_expiration 1000 true 0 0 == false
#guard validate_jwt_expiration (-1) true 0 500 == false
#guard validate_jwt_expiration (-1) false 0 500 == true
#guard validate_jwt_expiration 1000 true 0 1000 == false
#guard validate_jwt_expiration 1000 true 0 999 == true
#guard validate_jwt_not_before 1000 true 0 999 == false
#guard validate_jwt_not_before 1000 true 0 1000 == true
#guard split_jwt_parts #[97, 46, 98, 46, 99] == .ok (1, 3, true)
#guard split_jwt_parts #[97, 46, 98, 46, 99, 46, 100] == .ok (0, 0, false)
#guard split_jwt_parts #[46, 98, 46] == .ok (0, 0, false)

-- ---- RFC 8725 §3.1 Algorithm Verification & Confusion Defense --------------

private theorem ite_ne {α : Type} {c : Prop} [Decidable c] {a b x : α}
    (ha : a ≠ x) (hb : b ≠ x) : (if c then a else b) ≠ x := by
  split <;> assumption

theorem parse_jwt_alg_never_unspecified (s : Array UInt8) :
    parse_jwt_alg s ≠ JwtAlg.Unspecified := by
  unfold parse_jwt_alg
  dsimp only [Id.run, pure, Pure.pure]
  repeat (refine ite_ne (by decide) ?_)
  decide

theorem verify_jwt_algorithm_rejects_unknown (expected : JwtAlg) (allow_none : Bool) :
    verify_jwt_algorithm JwtAlg.Unknown expected allow_none = JwtError.UnsupportedAlgorithm := by
  rfl

theorem verify_jwt_algorithm_rejects_unspecified (expected : JwtAlg) (allow_none : Bool) :
    verify_jwt_algorithm JwtAlg.Unspecified expected allow_none = JwtError.UnsupportedAlgorithm := by
  rfl

theorem verify_jwt_algorithm_forbids_none_unless_explicit
    (expected : JwtAlg) (allow_none : Bool) :
    verify_jwt_algorithm JwtAlg.None expected allow_none = JwtError.None ↔
      allow_none = true ∧ expected = JwtAlg.None := by
  unfold verify_jwt_algorithm
  dsimp only [Id.run, pure, Pure.pure]
  cases allow_none <;> cases expected <;> simp

theorem verify_jwt_algorithm_none_always_rejected_when_disallowed (expected : JwtAlg) :
    verify_jwt_algorithm JwtAlg.None expected false = JwtError.UnsupportedAlgorithm := by
  rfl

theorem verify_jwt_algorithm_no_confusion (hdr expected : JwtAlg) (allow_none : Bool)
    (h : verify_jwt_algorithm hdr expected allow_none = JwtError.None) :
    hdr = expected ∧
    hdr ≠ JwtAlg.Unknown ∧
    hdr ≠ JwtAlg.Unspecified ∧
    (hdr = JwtAlg.None → allow_none = true) := by
  cases hdr <;> cases expected <;> cases allow_none <;>
    simp [verify_jwt_algorithm, Id.run, pure, Pure.pure] at h ⊢

theorem verify_jwt_algorithm_matches_known (alg : JwtAlg) (allow_none : Bool)
    (h1 : alg ≠ JwtAlg.Unknown) (h2 : alg ≠ JwtAlg.Unspecified) (h3 : alg ≠ JwtAlg.None) :
    verify_jwt_algorithm alg alg allow_none = JwtError.None := by
  cases alg <;> simp_all [verify_jwt_algorithm, Id.run, pure, Pure.pure]

-- ---- RFC 7519 §4.1.4 / §4.1.5 Expiration & Not-Before Claims ---------------

theorem validate_jwt_expiration_fails_closed_nonpos_clock
    (exp : Int64) (req : Bool) (leeway now_sec : Int64) (hnow : now_sec ≤ 0) :
    validate_jwt_expiration exp req leeway now_sec = false := by
  unfold validate_jwt_expiration
  dsimp only [Id.run, pure, Pure.pure]
  have hnot : ¬(now_sec > 0) := Int64.not_lt.mpr hnow
  simp [hnot]

theorem validate_jwt_expiration_missing_iff
    (req : Bool) (leeway now_sec : Int64) (hnow : now_sec > 0) :
    validate_jwt_expiration (-1) req leeway now_sec = !req := by
  unfold validate_jwt_expiration
  dsimp only [Id.run, pure, Pure.pure]
  simp [hnow]

theorem validate_jwt_expiration_rejects_negative
    (exp : Int64) (req : Bool) (leeway now_sec : Int64)
    (hneg : exp < 0) (hne : exp ≠ -1) :
    validate_jwt_expiration exp req leeway now_sec = false := by
  unfold validate_jwt_expiration
  dsimp only [Id.run, pure, Pure.pure]
  by_cases hnow : now_sec > 0
  · simp [hnow, beq_false_of_ne hne, hneg]
  · simp [hnow]

theorem validate_jwt_expiration_negative_leeway_clamped
    (exp : Int64) (req : Bool) (leeway now_sec : Int64) (hneg : leeway ≤ 0) :
    validate_jwt_expiration exp req leeway now_sec =
      validate_jwt_expiration exp req 0 now_sec := by
  have hmax : Hiss.max leeway 0 = Hiss.max 0 0 := by
    unfold Hiss.max
    by_cases hlt : leeway < 0
    · simp [hlt]
    · have heq : leeway = 0 := Int64.le_antisymm hneg (Int64.not_lt.mp hlt)
      simp [heq]
  unfold validate_jwt_expiration
  rw [hmax]

theorem validate_jwt_not_before_fails_closed_nonpos_clock
    (nbf : Int64) (req : Bool) (leeway now_sec : Int64) (hnow : now_sec ≤ 0) :
    validate_jwt_not_before nbf req leeway now_sec = false := by
  unfold validate_jwt_not_before
  dsimp only [Id.run, pure, Pure.pure]
  have hnot : ¬(now_sec > 0) := Int64.not_lt.mpr hnow
  simp [hnot]

theorem validate_jwt_not_before_missing_iff
    (req : Bool) (leeway now_sec : Int64) (hnow : now_sec > 0) :
    validate_jwt_not_before (-1) req leeway now_sec = !req := by
  unfold validate_jwt_not_before
  dsimp only [Id.run, pure, Pure.pure]
  simp [hnow]

theorem validate_jwt_not_before_rejects_negative
    (nbf : Int64) (req : Bool) (leeway now_sec : Int64)
    (hneg : nbf < 0) (hne : nbf ≠ -1) :
    validate_jwt_not_before nbf req leeway now_sec = false := by
  unfold validate_jwt_not_before
  dsimp only [Id.run, pure, Pure.pure]
  by_cases hnow : now_sec > 0
  · simp [hnow, beq_false_of_ne hne, hneg]
  · simp [hnow]

theorem validate_jwt_not_before_negative_leeway_clamped
    (nbf : Int64) (req : Bool) (leeway now_sec : Int64) (hneg : leeway ≤ 0) :
    validate_jwt_not_before nbf req leeway now_sec =
      validate_jwt_not_before nbf req 0 now_sec := by
  have hmax : Hiss.max leeway 0 = Hiss.max 0 0 := by
    unfold Hiss.max
    by_cases hlt : leeway < 0
    · simp [hlt]
    · have heq : leeway = 0 := Int64.le_antisymm hneg (Int64.not_lt.mp hlt)
      simp [heq]
  unfold validate_jwt_not_before
  rw [hmax]

-- ---- Compact JWS 3-Part Framing (`split_jwt_parts`) ------------------------

theorem split_jwt_parts_rejects_short (token : Array UInt8) (h : token.size < 3) :
    split_jwt_parts token = .ok (0, 0, false) := by
  have hlen := Hiss.int64_len_toInt token (by omega)
  have h3 : (3 : Int64).toInt = 3 := by decide
  have hnot : ¬(Hiss.len token >= 3) := by
    intro hh; have := Int64.le_iff_toInt_le.mp hh; omega
  unfold split_jwt_parts
  simp [hnot, pure, Except.pure]

theorem split_jwt_parts_rejects_oversize (token : Array UInt8)
    (h : 16384 < token.size) (hsz : token.size < 2 ^ 63) :
    split_jwt_parts token = .ok (0, 0, false) := by
  have hlen := Hiss.int64_len_toInt token hsz
  have hm : MAX_JWT_TOKEN_LEN.toInt = 16384 := by decide
  have hnot : ¬(Hiss.len token <= MAX_JWT_TOKEN_LEN) := by
    intro hh; have := Int64.le_iff_toInt_le.mp hh; omega
  unfold split_jwt_parts
  simp [hnot, pure, Except.pure]

end WingProofs.AuthJwtProps

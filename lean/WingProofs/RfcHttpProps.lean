-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.RfcHttp` (translated from goose-wing/rfc/http.goose).
import WingProofs.Gen.RfcHttp

namespace WingProofs.RfcHttpProps

open Hiss
open WingProofs.Gen.RfcHttp

-- Concrete ground-truth checks: status predicates (RFC 9110 §15).
#guard is_empty_body_status 100 == true
#guard is_empty_body_status 101 == true
#guard is_empty_body_status 103 == true
#guard is_empty_body_status 199 == true
#guard is_empty_body_status 200 == false
#guard is_empty_body_status 204 == true
#guard is_empty_body_status 205 == false
#guard is_empty_body_status 304 == true
#guard is_empty_body_status 404 == false
#guard is_empty_body_status 99 == false

#guard is_redirect_status 301 == true
#guard is_redirect_status 302 == true
#guard is_redirect_status 303 == true
#guard is_redirect_status 304 == false
#guard is_redirect_status 307 == true
#guard is_redirect_status 308 == true
#guard is_redirect_status 200 == false

#guard is_heuristically_cacheable_status 200 == true
#guard is_heuristically_cacheable_status 203 == true
#guard is_heuristically_cacheable_status 204 == true
#guard is_heuristically_cacheable_status 206 == true
#guard is_heuristically_cacheable_status 300 == true
#guard is_heuristically_cacheable_status 301 == true
#guard is_heuristically_cacheable_status 302 == false
#guard is_heuristically_cacheable_status 304 == false
#guard is_heuristically_cacheable_status 308 == true
#guard is_heuristically_cacheable_status 404 == true
#guard is_heuristically_cacheable_status 405 == true
#guard is_heuristically_cacheable_status 410 == true
#guard is_heuristically_cacheable_status 414 == true
#guard is_heuristically_cacheable_status 451 == true
#guard is_heuristically_cacheable_status 500 == false
#guard is_heuristically_cacheable_status 501 == true

-- Concrete ground-truth checks: 0-RTT early data methods (RFC 8470 §5.2, RFC 10008 §2).
#guard is_safe_for_early_data "GET".toUTF8.data == true
#guard is_safe_for_early_data "HEAD".toUTF8.data == true
#guard is_safe_for_early_data "TRACE".toUTF8.data == true
#guard is_safe_for_early_data "QUERY".toUTF8.data == true
#guard is_safe_for_early_data "OPTIONS".toUTF8.data == true
#guard is_safe_for_early_data "POST".toUTF8.data == false
#guard is_safe_for_early_data "PUT".toUTF8.data == false
#guard is_safe_for_early_data "DELETE".toUTF8.data == false
#guard is_safe_for_early_data "get".toUTF8.data == false
#guard is_safe_for_early_data "head".toUTF8.data == false
#guard is_safe_for_early_data "trace".toUTF8.data == false
#guard is_safe_for_early_data "query".toUTF8.data == false
#guard is_safe_for_early_data "options".toUTF8.data == false

-- Concrete ground-truth checks: DPoP nonce NQCHAR (RFC 9449 §8.1).
#guard is_valid_dpop_nonce #[] == false
#guard is_valid_dpop_nonce #[0x21] == true
#guard is_valid_dpop_nonce #[0x20] == false -- SP
#guard is_valid_dpop_nonce #[0x22] == false -- DQUOTE
#guard is_valid_dpop_nonce #[0x23] == true
#guard is_valid_dpop_nonce #[0x5B] == true
#guard is_valid_dpop_nonce #[0x5C] == false -- backslash
#guard is_valid_dpop_nonce #[0x5D] == true
#guard is_valid_dpop_nonce #[0x7E] == true
#guard is_valid_dpop_nonce #[0x7F] == false -- DEL
#guard is_valid_dpop_nonce #[0x80] == false -- non-ASCII
#guard is_valid_dpop_nonce (Array.replicate 512 0x41) == true
#guard is_valid_dpop_nonce (Array.replicate 513 0x41) == false

-- Concrete ground-truth checks: JWS header params (RFC 7515 §4.1) & JWT claims (RFC 7519 §4.1).
#guard is_standard_jws_header_param "alg".toUTF8.data == true
#guard is_standard_jws_header_param "jku".toUTF8.data == true
#guard is_standard_jws_header_param "jwk".toUTF8.data == true
#guard is_standard_jws_header_param "kid".toUTF8.data == true
#guard is_standard_jws_header_param "x5u".toUTF8.data == true
#guard is_standard_jws_header_param "x5c".toUTF8.data == true
#guard is_standard_jws_header_param "x5t".toUTF8.data == true
#guard is_standard_jws_header_param "x5t#S256".toUTF8.data == true
#guard is_standard_jws_header_param "typ".toUTF8.data == true
#guard is_standard_jws_header_param "cty".toUTF8.data == true
#guard is_standard_jws_header_param "crit".toUTF8.data == true
#guard is_standard_jws_header_param "ALG".toUTF8.data == false
#guard is_standard_jws_header_param "none".toUTF8.data == false

#guard is_jwt_standard_claim_name "iss".toUTF8.data == true
#guard is_jwt_standard_claim_name "sub".toUTF8.data == true
#guard is_jwt_standard_claim_name "aud".toUTF8.data == true
#guard is_jwt_standard_claim_name "exp".toUTF8.data == true
#guard is_jwt_standard_claim_name "nbf".toUTF8.data == true
#guard is_jwt_standard_claim_name "iat".toUTF8.data == true
#guard is_jwt_standard_claim_name "jti".toUTF8.data == true
#guard is_jwt_standard_claim_name "ISS".toUTF8.data == false
#guard is_jwt_standard_claim_name "scope".toUTF8.data == false

-- Concrete ground-truth checks: GREASE token types (RFC 9577 §6.2.1).
#guard is_grease_token_type 0x0000 == true
#guard is_grease_token_type 0x0001 == false -- TOKEN_TYPE_VOPRF_P384
#guard is_grease_token_type 0x0002 == false -- TOKEN_TYPE_BLIND_RSA
#guard is_grease_token_type 0x02AA == true
#guard is_grease_token_type 0x1132 == true
#guard is_grease_token_type 0x2E96 == true
#guard is_grease_token_type 0x3CD3 == true
#guard is_grease_token_type 0x4473 == true
#guard is_grease_token_type 0x5A63 == true
#guard is_grease_token_type 0x6D32 == true
#guard is_grease_token_type 0x7F3F == true
#guard is_grease_token_type 0x8D07 == true
#guard is_grease_token_type 0x916B == true
#guard is_grease_token_type 0xA6A4 == true
#guard is_grease_token_type 0xBEAB == true
#guard is_grease_token_type 0xC3F3 == true
#guard is_grease_token_type 0xDA42 == true
#guard is_grease_token_type 0xE944 == true
#guard is_grease_token_type 0xF057 == true
#guard is_grease_token_type 0xFFFF == false

-- Exact specification of `is_empty_body_status` (RFC 9110 §15).
theorem is_empty_body_status_iff (code : Int32) :
    is_empty_body_status code = true ↔
      (100 ≤ code.toInt ∧ code.toInt < 200) ∨ code = 204 ∨ code = 304 := by
  unfold is_empty_body_status STATUS_NO_CONTENT STATUS_NOT_MODIFIED
  simp only [Id.run, pure, Pure.pure, Bool.or_eq_true, Bool.and_eq_true,
    decide_eq_true_eq, beq_iff_eq]
  have h100 : (100 : Int32).toInt = 100 := by decide
  have h200 : (200 : Int32).toInt = 200 := by decide
  constructor
  · rintro ((⟨hlo, hhi⟩ | h204) | h304)
    · left; exact ⟨by rw [← h100]; exact Int32.le_iff_toInt_le.mp hlo,
        by rw [← h200]; exact Int32.lt_iff_toInt_lt.mp hhi⟩
    · right; left; exact h204
    · right; right; exact h304
  · rintro (⟨hlo, hhi⟩ | h204 | h304)
    · left; left
      exact ⟨Int32.le_iff_toInt_le.mpr (by rw [h100]; exact hlo),
        Int32.lt_iff_toInt_lt.mpr (by rw [h200]; exact hhi)⟩
    · left; right; exact h204
    · right; exact h304

-- Exact specification of `is_redirect_status` (RFC 9110 §15.4).
theorem is_redirect_status_iff (code : Int32) :
    is_redirect_status code = true ↔
      code = 301 ∨ code = 302 ∨ code = 303 ∨ code = 307 ∨ code = 308 := by
  unfold is_redirect_status STATUS_MOVED_PERMANENTLY STATUS_FOUND STATUS_SEE_OTHER
    STATUS_TEMPORARY_REDIRECT STATUS_PERMANENT_REDIRECT
  simp only [Id.run, pure, Pure.pure, Bool.or_eq_true, beq_iff_eq, or_assoc]

-- Redirect statuses are never empty-body statuses (304 is NOT in `is_redirect_status`).
theorem redirect_not_empty_body (code : Int32) :
    is_redirect_status code = true → is_empty_body_status code = false := by
  intro hr
  rw [is_redirect_status_iff] at hr
  cases h : is_empty_body_status code
  · rfl
  · rw [is_empty_body_status_iff] at h
    rcases hr with rfl | rfl | rfl | rfl | rfl <;> simp at h

-- Exact specification of `is_heuristically_cacheable_status` (RFC 9110 §15.1).
theorem is_heuristically_cacheable_status_iff (c : Int32) :
    is_heuristically_cacheable_status c = true ↔
      c = 200 ∨ c = 203 ∨ c = 204 ∨ c = 206 ∨ c = 300 ∨ c = 301 ∨ c = 308 ∨
      c = 404 ∨ c = 405 ∨ c = 410 ∨ c = 414 ∨ c = 451 ∨ c = 501 := by
  unfold is_heuristically_cacheable_status
  simp only [Id.run, pure, Pure.pure, Bool.or_eq_true, beq_iff_eq, or_assoc]

-- Redirect statuses that are heuristically cacheable are exactly 301 and 308 (RFC 9110 §15.4).
theorem redirect_cacheable_iff (c : Int32) :
    (is_redirect_status c = true ∧ is_heuristically_cacheable_status c = true) ↔
      c = 301 ∨ c = 308 := by
  rw [is_redirect_status_iff, is_heuristically_cacheable_status_iff]
  constructor
  · rintro ⟨hr, hc⟩
    rcases hr with rfl | rfl | rfl | rfl | rfl
    · left; rfl
    · exfalso; simp at hc
    · exfalso; simp at hc
    · exfalso; simp at hc
    · right; rfl
  · rintro (rfl | rfl) <;> simp

-- Exact specification of `is_safe_for_early_data` (RFC 8470 §5.2, RFC 10008 §2).
theorem is_safe_for_early_data_iff (m : Array UInt8) :
    is_safe_for_early_data m = true ↔
      m = #[71, 69, 84] ∨
      m = #[72, 69, 65, 68] ∨
      m = #[84, 82, 65, 67, 69] ∨
      m = #[81, 85, 69, 82, 89] ∨
      m = #[79, 80, 84, 73, 79, 78, 83] := by
  unfold is_safe_for_early_data
  simp only [Id.run, pure, Pure.pure]
  constructor
  · intro h
    split at h
    · simp only [beq_iff_eq] at h; left; exact h
    · split at h
      · simp only [beq_iff_eq] at h; right; left; exact h
      · split at h
        · simp only [Bool.or_eq_true, beq_iff_eq] at h
          rcases h with ht | hq
          · right; right; left; exact ht
          · right; right; right; left; exact hq
        · split at h
          · simp only [beq_iff_eq] at h; right; right; right; right; exact h
          · cases h
  · rintro (rfl | rfl | rfl | rfl | rfl) <;> decide

-- Reference spec mirroring `rfc/http.goose:327` `is_safe_http_method` (skipped in Gen due to `eq_ascii_fold`).
def is_safe_http_method_spec (m : Array UInt8) : Bool :=
  let lower := m.toList.map (fun b => if b >= 0x41 && b <= 0x5A then b + 0x20 else b)
  lower == [103, 101, 116] || lower == [104, 101, 97, 100] ||
  lower == [116, 114, 97, 99, 101] || lower == [111, 112, 116, 105, 111, 110, 115]

-- Every method accepted by `is_safe_for_early_data` other than RFC 10008 `QUERY` is in `is_safe_http_method_spec`.
theorem early_data_subset_safe_except_query (m : Array UInt8)
    (he : is_safe_for_early_data m = true)
    (hq : m ≠ #[81, 85, 69, 82, 89]) :
    is_safe_http_method_spec m = true := by
  rw [is_safe_for_early_data_iff] at he
  rcases he with rfl | rfl | rfl | heq | rfl
  · rfl
  · rfl
  · rfl
  · exact absurd heq hq
  · rfl

-- Explicit divergence note proven: RFC 10008 `QUERY` is allowed in `is_safe_for_early_data`
-- (`rfc/http.goose:357`) but omitted from `is_safe_http_method` (`rfc/http.goose:327`).
theorem query_early_data_not_safe_http_method :
    is_safe_for_early_data #[81, 85, 69, 82, 89] = true ∧
    is_safe_http_method_spec #[81, 85, 69, 82, 89] = false := by
  exact ⟨by decide, rfl⟩

-- Predicate matching RFC 9449 §8.1 `NQCHAR`.
def is_nqchar (b : UInt8) : Bool :=
  b == 0x21 || (b >= 0x23 && b <= 0x5B) || (b >= 0x5D && b <= 0x7E)

private theorem forIn_early_false_list {α : Type} (p : α → Bool) (xs : List α) :
    (Id.run do
      for x in xs do
        if !(p x) then
          return false
      return true) = xs.all p := by
  induction xs with
  | nil => simp [Id.run, List.forIn_nil, pure, Pure.pure, bind, Bind.bind]
  | cons x rest ih =>
    cases hp : p x with
    | false =>
      simp [Id.run, List.forIn_cons, hp, pure, Pure.pure, bind, Bind.bind]
    | true =>
      simpa [Id.run, List.forIn_cons, hp, pure, Pure.pure, bind, Bind.bind] using ih

private theorem forIn_early_false_array {α : Type} (p : α → Bool) (xs : Array α) :
    (Id.run do
      for x in xs do
        if !(p x) then
          return false
      return true) = xs.toList.all p := by
  rw [show (Id.run do
      for x in xs do
        if !(p x) then
          return false
      return true) = (Id.run do
      for x in xs.toList do
        if !(p x) then
          return false
      return true) by simp only [Id.run, ← Array.forIn_toList]]
  exact forIn_early_false_list p xs.toList

-- Exact specification of `is_valid_dpop_nonce` (RFC 9449 §8.1):
-- length in `[1, 512]` and every byte in `NQCHAR` (for arrays with `size < 2 ^ 63`).
theorem is_valid_dpop_nonce_iff (nonce : Array UInt8) (hsz_lt : nonce.size < 2 ^ 63) :
    is_valid_dpop_nonce nonce = true ↔
      1 ≤ nonce.size ∧ nonce.size ≤ 512 ∧ ∀ b ∈ nonce.toList, is_nqchar b = true := by
  unfold is_valid_dpop_nonce MAX_DPOP_NONCE_LEN
  have hsz : (Hiss.len nonce).toInt = (nonce.size : Int) := by
    unfold Hiss.len; exact int64_toInt_ofNat_lt hsz_lt
  have hguard : (decide ((Hiss.len nonce) > 0) && decide ((Hiss.len nonce) ≤ 512)) = true ↔
      1 ≤ nonce.size ∧ nonce.size ≤ 512 := by
    simp only [Bool.and_eq_true, decide_eq_true_eq, gt_iff_lt,
      Int64.lt_iff_toInt_lt, Int64.le_iff_toInt_le, hsz,
      show (0 : Int64).toInt = 0 by decide, show (512 : Int64).toInt = 512 by decide]
    omega
  by_cases hg : 1 ≤ nonce.size ∧ nonce.size ≤ 512
  · have hgt : (decide ((Hiss.len nonce) > 0) && decide ((Hiss.len nonce) ≤ 512)) = true := hguard.mpr hg
    simp only [Id.run, pure, Pure.pure, hgt, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    have hloop : (Id.run do
      for b in nonce do
        let valid := ((b == 0x21) || ((b >= 0x23) && (b <= 0x5b))) || ((b >= 0x5d) && (b <= 0x7e))
        if !(valid) then
          return false
      return true) = nonce.toList.all is_nqchar := by
      simpa [is_nqchar] using forIn_early_false_array is_nqchar nonce
    change (Id.run do
      for b in nonce do
        let valid := ((b == 0x21) || ((b >= 0x23) && (b <= 0x5b))) || ((b >= 0x5d) && (b <= 0x7e))
        if !(valid) then
          return false
      return true) = true ↔ _
    rw [hloop, List.all_eq_true]
    exact ⟨fun hall => ⟨hg.1, hg.2, hall⟩, fun ⟨_, _, hall⟩ => hall⟩
  · have hgf : (decide ((Hiss.len nonce) > 0) && decide ((Hiss.len nonce) ≤ 512)) = false := by
      cases hc : (decide ((Hiss.len nonce) > 0) && decide ((Hiss.len nonce) ≤ 512))
      · rfl
      · exact absurd (hguard.mp hc) hg
    simp only [Id.run, pure, Pure.pure, hgf, Bool.not_false, ↓reduceIte, Bool.false_eq_true,
      false_iff]
    intro ⟨h1, h2, _⟩
    exact hg ⟨h1, h2⟩

-- Every accepted DPoP nonce byte lies in printable ASCII 0x21..0x7E and is neither `"` nor `\`.
theorem nqchar_excludes_dquote_backslash_ctl (b : UInt8) (h : is_nqchar b = true) :
    0x21 ≤ b.toNat ∧ b.toNat ≤ 0x7E ∧ b ≠ 0x22 ∧ b ≠ 0x5C := by
  simp only [is_nqchar, Bool.or_eq_true, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq,
    ge_iff_le, UInt8.le_iff_toNat_le,
    show (0x23 : UInt8).toNat = 0x23 by decide, show (0x5B : UInt8).toNat = 0x5B by decide,
    show (0x5D : UInt8).toNat = 0x5D by decide, show (0x7E : UInt8).toNat = 0x7E by decide] at h
  rcases h with (rfl | ⟨h1, h2⟩) | ⟨h1, h2⟩
  · decide
  · refine ⟨by omega, by omega, ?_, ?_⟩
    · intro he; subst he; exact absurd h1 (by decide)
    · intro he; subst he; exact absurd h2 (by decide)
  · refine ⟨by omega, by omega, ?_, ?_⟩
    · intro he; subst he; exact absurd h1 (by decide)
    · intro he; subst he; exact absurd h1 (by decide)

-- Exact specification of `is_standard_jws_header_param` (RFC 7515 §4.1).
theorem is_standard_jws_header_param_iff (name : Array UInt8) :
    is_standard_jws_header_param name = true ↔
      name = #[97, 108, 103] ∨ name = #[106, 107, 117] ∨ name = #[106, 119, 107] ∨
      name = #[107, 105, 100] ∨ name = #[120, 53, 117] ∨ name = #[120, 53, 99] ∨
      name = #[120, 53, 116] ∨ name = #[120, 53, 116, 35, 83, 50, 53, 54] ∨
      name = #[116, 121, 112] ∨ name = #[99, 116, 121] ∨ name = #[99, 114, 105, 116] := by
  unfold is_standard_jws_header_param
  simp only [Id.run, pure, Pure.pure, Bool.or_eq_true, beq_iff_eq, or_assoc]

-- Exact specification of `is_jwt_standard_claim_name` (RFC 7519 §4.1).
theorem is_jwt_standard_claim_name_iff (name : Array UInt8) :
    is_jwt_standard_claim_name name = true ↔
      name = #[105, 115, 115] ∨ name = #[115, 117, 98] ∨ name = #[97, 117, 100] ∨
      name = #[101, 120, 112] ∨ name = #[110, 98, 102] ∨ name = #[105, 97, 116] ∨
      name = #[106, 116, 105] := by
  unfold is_jwt_standard_claim_name
  simp only [Id.run, pure, Pure.pure, Bool.or_eq_true, beq_iff_eq, or_assoc]

-- RFC 9577 §6.2.1: GREASE token types are disjoint from real Privacy Pass token types 0x0001 and 0x0002.
theorem grease_disjoint_from_real_token_types :
    is_grease_token_type 0x0001 = false ∧ is_grease_token_type 0x0002 = false := by
  decide

-- Exact characterization of `is_grease_token_type` (RFC 9577 §6.2.1).
theorem is_grease_token_type_mem (t : UInt16) :
    is_grease_token_type t = true ↔
      t ∈ ([0x0000, 0x02AA, 0x1132, 0x2E96, 0x3CD3, 0x4473, 0x5A63, 0x6D32,
            0x7F3F, 0x8D07, 0x916B, 0xA6A4, 0xBEAB, 0xC3F3, 0xDA42, 0xE944, 0xF057] : List UInt16) := by
  unfold is_grease_token_type
  have hlist : ∀ (xs : List UInt16),
      (Id.run do
        for g in xs do
          if t == g then
            return true
        return false) = true ↔ t ∈ xs := by
    intro xs
    induction xs with
    | nil => simp [Id.run, List.forIn_nil, pure, Pure.pure, bind, Bind.bind]
    | cons x rest ih =>
      cases htx : (t == x) with
      | true =>
        have heq : t = x := beq_iff_eq.mp htx
        subst heq
        simp [Id.run, List.forIn_cons, pure, Pure.pure, bind, Bind.bind]
      | false =>
        have hne : t ≠ x := fun heq => by subst heq; simp at htx
        simpa [Id.run, List.forIn_cons, htx, hne, pure, Pure.pure, bind, Bind.bind] using ih
  rw [show (Id.run do
      for g in #[0x0000, 0x02AA, 0x1132, 0x2E96, 0x3CD3, 0x4473, 0x5A63, 0x6D32,
            0x7F3F, 0x8D07, 0x916B, 0xA6A4, 0xBEAB, 0xC3F3, 0xDA42, 0xE944, 0xF057] do
        if t == g then
          return true
      return false) = (Id.run do
      for g in [0x0000, 0x02AA, 0x1132, 0x2E96, 0x3CD3, 0x4473, 0x5A63, 0x6D32,
            0x7F3F, 0x8D07, 0x916B, 0xA6A4, 0xBEAB, 0xC3F3, 0xDA42, 0xE944, 0xF057] do
        if t == g then
          return true
      return false) by simp only [Id.run, ← Array.forIn_toList]]
  exact hlist [0x0000, 0x02AA, 0x1132, 0x2E96, 0x3CD3, 0x4473, 0x5A63, 0x6D32,
         0x7F3F, 0x8D07, 0x916B, 0xA6A4, 0xBEAB, 0xC3F3, 0xDA42, 0xE944, 0xF057]

end WingProofs.RfcHttpProps

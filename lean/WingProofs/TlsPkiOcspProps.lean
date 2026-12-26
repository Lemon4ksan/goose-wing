-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import WingProofs.Gen.TlsPkiOcsp

/-!
Pure-kernel formal proofs for `tls/pki_ocsp_internal.goose` (`WingProofs.Gen.TlsPkiOcsp`).

Proves RFC 6960 §4.2.2.1 OCSP temporal validation invariants:
- Inverted `thisUpdate > nextUpdate` (when `has_next_update = true`) returns `BadCertificateStatusResponse`.
- Exact `CloseNotify` vs `CertificateExpired` iff characterization both with and without `nextUpdate`.
- Boundary inclusivity (`now = thisUpdate` and `now = nextUpdate` both pass).
- Complete alert range classification (`{CloseNotify, BadCertificateStatusResponse, CertificateExpired}`).
-/

namespace WingProofs.TlsPkiOcspProps

open Hiss
open WingProofs.Gen.TlsPkiOcsp

-- Inverted OCSP window (`has_next_update = true ∧ this_update > next_update`) always returns
-- `BadCertificateStatusResponse`.
theorem ocsp_temporal_inverted (resp : ParsedOcspResponse) (now_unix : Int64)
    (hnext : resp.has_next_update = true) (hinv : resp.this_update > resp.next_update) :
    x509_validate_ocsp_temporal resp now_unix = Alert.BadCertificateStatusResponse := by
  unfold x509_validate_ocsp_temporal
  simp [Id.run, pure, Pure.pure, hnext, hinv]

-- Valid OCSP response with `nextUpdate`: `CloseNotify` iff `this_update ≤ now_unix ≤ next_update`,
-- and `CertificateExpired` otherwise.
theorem ocsp_temporal_with_next_iff (resp : ParsedOcspResponse) (now_unix : Int64)
    (hnext : resp.has_next_update = true) (hord : resp.this_update ≤ resp.next_update) :
    (x509_validate_ocsp_temporal resp now_unix = Alert.CloseNotify ↔
      resp.this_update ≤ now_unix ∧ now_unix ≤ resp.next_update) ∧
    (x509_validate_ocsp_temporal resp now_unix = Alert.CertificateExpired ↔
      now_unix < resp.this_update ∨ resp.next_update < now_unix) := by
  unfold x509_validate_ocsp_temporal
  dsimp only [Id.run, pure, Pure.pure]
  have hninv : decide (resp.this_update > resp.next_update) = false := decide_eq_false (Int64.not_lt.mpr hord)
  simp only [hnext, hninv, Bool.and_false, Bool.false_eq_true, ↓reduceIte]
  split
  · next hlt =>
    have hnle : ¬(resp.this_update ≤ now_unix) := Int64.not_le.mpr hlt
    exact ⟨⟨(fun h => nomatch h), fun h => absurd h.1 hnle⟩, ⟨fun _ => Or.inl hlt, fun _ => rfl⟩⟩
  · next hlt =>
    have hge : resp.this_update ≤ now_unix := Int64.not_lt.mp hlt
    split
    · next hgt =>
      have hnle : ¬(now_unix ≤ resp.next_update) := Int64.not_le.mpr hgt
      exact ⟨⟨(fun h => nomatch h), fun h => absurd h.2 hnle⟩, ⟨fun _ => Or.inr hgt, fun _ => rfl⟩⟩
    · next hgt =>
      have hle : now_unix ≤ resp.next_update := Int64.not_lt.mp hgt
      exact ⟨⟨fun _ => ⟨hge, hle⟩, fun _ => rfl⟩,
        ⟨(fun h => nomatch h), fun h => h.elim (fun h1 => absurd h1 hlt) (fun h2 => absurd h2 hgt)⟩⟩

-- OCSP response without `nextUpdate`: `CloseNotify` iff `now_unix ≥ this_update` and elapsed age
-- does not exceed `MAX_REVOCATION_AGE_SECS` (864000 s = 10 days).
theorem ocsp_temporal_without_next_iff (resp : ParsedOcspResponse) (now_unix : Int64)
    (hno : resp.has_next_update = false) :
    (x509_validate_ocsp_temporal resp now_unix = Alert.CloseNotify ↔
      resp.this_update ≤ now_unix ∧ sub_sat_i64 now_unix resp.this_update ≤ MAX_REVOCATION_AGE_SECS) ∧
    (x509_validate_ocsp_temporal resp now_unix = Alert.CertificateExpired ↔
      now_unix < resp.this_update ∨ MAX_REVOCATION_AGE_SECS < sub_sat_i64 now_unix resp.this_update) := by
  unfold x509_validate_ocsp_temporal
  dsimp only [Id.run, pure, Pure.pure]
  simp only [hno, Bool.false_and, Bool.false_eq_true, ↓reduceIte]
  generalize sub_sat_i64 now_unix resp.this_update = age
  split
  · next hlt =>
    have hnle : ¬(resp.this_update ≤ now_unix) := Int64.not_le.mpr hlt
    exact ⟨⟨(fun h => nomatch h), fun h => absurd h.1 hnle⟩, ⟨fun _ => Or.inl hlt, fun _ => rfl⟩⟩
  · next hlt =>
    have hge : resp.this_update ≤ now_unix := Int64.not_lt.mp hlt
    split
    · next hage =>
      have hnle : ¬(age ≤ MAX_REVOCATION_AGE_SECS) := Int64.not_le.mpr hage
      exact ⟨⟨(fun h => nomatch h), fun h => absurd h.2 hnle⟩, ⟨fun _ => Or.inr hage, fun _ => rfl⟩⟩
    · next hage =>
      have hle : age ≤ MAX_REVOCATION_AGE_SECS := Int64.not_lt.mp hage
      exact ⟨⟨fun _ => ⟨hge, hle⟩, fun _ => rfl⟩,
        ⟨(fun h => nomatch h), fun h => h.elim (fun h1 => absurd h1 hlt) (fun h2 => absurd h2 hage)⟩⟩

-- Inclusive endpoints: `this_update` and `next_update` are both valid when `this_update ≤ next_update`.
theorem ocsp_temporal_boundaries_inclusive (resp : ParsedOcspResponse)
    (hnext : resp.has_next_update = true) (hord : resp.this_update ≤ resp.next_update) :
    x509_validate_ocsp_temporal resp resp.this_update = Alert.CloseNotify ∧
    x509_validate_ocsp_temporal resp resp.next_update = Alert.CloseNotify :=
  ⟨(ocsp_temporal_with_next_iff resp resp.this_update hnext hord).1.mpr ⟨Int64.le_refl _, hord⟩,
   (ocsp_temporal_with_next_iff resp resp.next_update hnext hord).1.mpr ⟨hord, Int64.le_refl _⟩⟩

-- `x509_validate_ocsp_temporal` only returns `CloseNotify`, `BadCertificateStatusResponse`, or `CertificateExpired`.
theorem ocsp_temporal_alert_range (resp : ParsedOcspResponse) (now_unix : Int64) :
    x509_validate_ocsp_temporal resp now_unix = Alert.CloseNotify ∨
    x509_validate_ocsp_temporal resp now_unix = Alert.BadCertificateStatusResponse ∨
    x509_validate_ocsp_temporal resp now_unix = Alert.CertificateExpired := by
  cases hnext : resp.has_next_update
  · by_cases h : resp.this_update ≤ now_unix ∧ sub_sat_i64 now_unix resp.this_update ≤ MAX_REVOCATION_AGE_SECS
    · exact Or.inl ((ocsp_temporal_without_next_iff resp now_unix hnext).1.mpr h)
    · have h2 : now_unix < resp.this_update ∨ MAX_REVOCATION_AGE_SECS < sub_sat_i64 now_unix resp.this_update := by
        by_cases h1 : now_unix < resp.this_update
        · exact Or.inl h1
        · right; by_cases hlt : MAX_REVOCATION_AGE_SECS < sub_sat_i64 now_unix resp.this_update
          · exact hlt
          · exact absurd ⟨Int64.not_lt.mp h1, Int64.not_lt.mp hlt⟩ h
      exact Or.inr (Or.inr ((ocsp_temporal_without_next_iff resp now_unix hnext).2.mpr h2))
  · by_cases hinv : resp.this_update > resp.next_update
    · exact Or.inr (Or.inl (ocsp_temporal_inverted resp now_unix hnext hinv))
    · have hord : resp.this_update ≤ resp.next_update := Int64.not_lt.mp hinv
      by_cases h : resp.this_update ≤ now_unix ∧ now_unix ≤ resp.next_update
      · exact Or.inl ((ocsp_temporal_with_next_iff resp now_unix hnext hord).1.mpr h)
      · have h2 : now_unix < resp.this_update ∨ resp.next_update < now_unix := by
          by_cases h1 : now_unix < resp.this_update
          · exact Or.inl h1
          · right; by_cases hgt : resp.next_update < now_unix
            · exact hgt
            · exact absurd ⟨Int64.not_lt.mp h1, Int64.not_lt.mp hgt⟩ h
        exact Or.inr (Or.inr ((ocsp_temporal_with_next_iff resp now_unix hnext hord).2.mpr h2))

#guard x509_validate_ocsp_temporal { this_update := 1000, next_update := 2000, has_next_update := true } 1500 == Alert.CloseNotify
#guard x509_validate_ocsp_temporal { this_update := 2000, next_update := 1000, has_next_update := true } 1500 == Alert.BadCertificateStatusResponse
#guard x509_validate_ocsp_temporal { this_update := 1000, next_update := 2000, has_next_update := true } 2001 == Alert.CertificateExpired
#guard x509_validate_ocsp_temporal { this_update := 1000, has_next_update := false } 999 == Alert.CertificateExpired

end WingProofs.TlsPkiOcspProps

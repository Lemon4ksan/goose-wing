-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import WingProofs.Gen.TlsX509Chain

/-!
Pure-kernel formal proofs for `tls/x509_chain_internal.goose` (`WingProofs.Gen.TlsX509Chain`).

Proves RFC 5280 §6.1.3 certificate and trust-anchor validity window invariants:
- `validate_chain_cert_validity` rejects inverted windows (`not_before > not_after`) with `BadCertificate`,
  clamps negative grace to `0` and caps positive grace at `MAX_EXPIRED_LEAF_GRACE_SEC` (30 days),
  and returns `CloseNotify` iff `not_before ≤ now ≤ add_sat_i64 not_after bounded_grace`.
- `x509_validate_anchor_validity` returns `CloseNotify` when `has_validity = false`,
  `BadCertificate` when inverted, `CertificateExpired` outside `[not_before, not_after]`,
  and `CloseNotify` iff inside `[not_before, not_after]`.
-/

namespace WingProofs.TlsX509ChainProps

open Hiss
open WingProofs.Gen.TlsX509Chain

-- Inverted certificate validity (`not_before > not_after`) always yields `BadCertificate`.
theorem chain_cert_validity_inverted (cert : ParsedCert) (now_unix grace : Int64)
    (hinv : cert.validity_not_before > cert.validity_not_after) :
    validate_chain_cert_validity cert now_unix grace = Alert.BadCertificate := by
  unfold validate_chain_cert_validity
  simp [Id.run, pure, Pure.pure, hinv]

-- Non-positive grace values behave identically to zero grace (`0`).
theorem chain_cert_validity_nonpos_grace (cert : ParsedCert) (now_unix grace : Int64)
    (hle : grace ≤ 0) :
    validate_chain_cert_validity cert now_unix grace =
      validate_chain_cert_validity cert now_unix 0 := by
  unfold validate_chain_cert_validity
  dsimp only [Id.run, pure, Pure.pure]
  have hn : ¬(grace > 0) := Int64.not_lt.mpr hle
  have h0 : ¬((0 : Int64) > 0) := by decide
  simp [hn, h0]

-- Grace values exceeding `MAX_EXPIRED_LEAF_GRACE_SEC` (2592000 s) are capped at `MAX_EXPIRED_LEAF_GRACE_SEC`.
theorem chain_cert_validity_grace_capped (cert : ParsedCert) (now_unix grace : Int64)
    (hge : MAX_EXPIRED_LEAF_GRACE_SEC ≤ grace) :
    validate_chain_cert_validity cert now_unix grace =
      validate_chain_cert_validity cert now_unix MAX_EXPIRED_LEAF_GRACE_SEC := by
  unfold validate_chain_cert_validity
  dsimp only [Id.run, pure, Pure.pure]
  have hpos_m : MAX_EXPIRED_LEAF_GRACE_SEC > 0 := by decide
  have hpos_g : grace > 0 := by
    have h1 := Int64.lt_iff_toInt_lt.mp hpos_m
    have h2 := Int64.le_iff_toInt_le.mp hge
    exact Int64.lt_iff_toInt_lt.mpr (by omega)
  have hmin_g : Hiss.min grace MAX_EXPIRED_LEAF_GRACE_SEC = MAX_EXPIRED_LEAF_GRACE_SEC := by
    unfold Hiss.min
    split
    · rfl
    · next hnlt =>
      have hle : grace ≤ MAX_EXPIRED_LEAF_GRACE_SEC := Int64.not_lt.mp hnlt
      have h1 := Int64.le_iff_toInt_le.mp hle
      have h2 := Int64.le_iff_toInt_le.mp hge
      have ht1 : grace.toBitVec.toInt = grace.toInt := rfl
      have ht2 : MAX_EXPIRED_LEAF_GRACE_SEC.toBitVec.toInt = MAX_EXPIRED_LEAF_GRACE_SEC.toInt := rfl
      exact Int64.toBitVec_inj.mp (BitVec.eq_of_toInt_eq (by omega))
  have hmin_m : Hiss.min MAX_EXPIRED_LEAF_GRACE_SEC MAX_EXPIRED_LEAF_GRACE_SEC =
      MAX_EXPIRED_LEAF_GRACE_SEC := by
    unfold Hiss.min; decide
  simp [hpos_g, hpos_m, hmin_g, hmin_m]

-- Exact validity partition for non-inverted certificates.
theorem chain_cert_validity_iff (cert : ParsedCert) (now_unix grace : Int64)
    (hord : cert.validity_not_before ≤ cert.validity_not_after) :
    let bounded_grace := if grace > 0 then Hiss.min grace MAX_EXPIRED_LEAF_GRACE_SEC else 0
    let eff := add_sat_i64 cert.validity_not_after bounded_grace
    (validate_chain_cert_validity cert now_unix grace = Alert.CloseNotify ↔
      cert.validity_not_before ≤ now_unix ∧ now_unix ≤ eff) ∧
    (validate_chain_cert_validity cert now_unix grace = Alert.CertificateExpired ↔
      now_unix < cert.validity_not_before ∨ eff < now_unix) := by
  intro bounded_grace eff
  unfold validate_chain_cert_validity
  dsimp only [Id.run, pure, Pure.pure]
  have hninv : ¬(cert.validity_not_before > cert.validity_not_after) := Int64.not_lt.mpr hord
  simp only [hninv, ↓reduceIte]
  have hgoal :
      ((if (decide (now_unix < cert.validity_not_before) || decide (now_unix > eff)) = true
          then Alert.CertificateExpired else Alert.CloseNotify) = Alert.CloseNotify ↔
        cert.validity_not_before ≤ now_unix ∧ now_unix ≤ eff) ∧
      ((if (decide (now_unix < cert.validity_not_before) || decide (now_unix > eff)) = true
          then Alert.CertificateExpired else Alert.CloseNotify) = Alert.CertificateExpired ↔
        now_unix < cert.validity_not_before ∨ eff < now_unix) := by
    by_cases hbad : now_unix < cert.validity_not_before ∨ eff < now_unix
    · have hb : (decide (now_unix < cert.validity_not_before) || decide (now_unix > eff)) = true := by
        rcases hbad with h1 | h2
        · simp [h1]
        · simp [show now_unix > eff from h2]
      simp only [hb, ↓reduceIte]
      have hnot : ¬(cert.validity_not_before ≤ now_unix ∧ now_unix ≤ eff) := by
        rintro ⟨h1, h2⟩
        rcases hbad with hlt | hgt
        · exact Int64.not_le.mpr hlt h1
        · exact Int64.not_le.mpr hgt h2
      exact ⟨⟨(fun h => nomatch h), fun h => absurd h hnot⟩, ⟨fun _ => hbad, fun _ => trivial⟩⟩
    · have hb : (decide (now_unix < cert.validity_not_before) || decide (now_unix > eff)) = false := by
        cases hc : (decide (now_unix < cert.validity_not_before) || decide (now_unix > eff))
        · rfl
        · exfalso; simp only [Bool.or_eq_true, decide_eq_true_eq] at hc; exact hbad hc
      have hgood : cert.validity_not_before ≤ now_unix ∧ now_unix ≤ eff :=
        ⟨Int64.not_lt.mp (fun h => hbad (Or.inl h)), Int64.not_lt.mp (fun h => hbad (Or.inr h))⟩
      simp only [hb, Bool.false_eq_true, ↓reduceIte]
      exact ⟨⟨fun _ => hgood, fun _ => trivial⟩, ⟨(fun h => nomatch h), fun h => absurd h hbad⟩⟩
  exact hgoal

-- `validate_chain_cert_validity` only returns `CloseNotify`, `BadCertificate`, or `CertificateExpired`.
theorem chain_cert_validity_alert_range (cert : ParsedCert) (now_unix grace : Int64) :
    validate_chain_cert_validity cert now_unix grace = Alert.CloseNotify ∨
    validate_chain_cert_validity cert now_unix grace = Alert.BadCertificate ∨
    validate_chain_cert_validity cert now_unix grace = Alert.CertificateExpired := by
  by_cases hinv : cert.validity_not_before > cert.validity_not_after
  · exact Or.inr (Or.inl (chain_cert_validity_inverted cert now_unix grace hinv))
  · have hord : cert.validity_not_before ≤ cert.validity_not_after := Int64.not_lt.mp hinv
    have hiff := chain_cert_validity_iff cert now_unix grace hord
    dsimp only at hiff
    by_cases hbad : now_unix < cert.validity_not_before ∨
        add_sat_i64 cert.validity_not_after
          (if grace > 0 then Hiss.min grace MAX_EXPIRED_LEAF_GRACE_SEC else 0) < now_unix
    · exact Or.inr (Or.inr (hiff.2.mpr hbad))
    · exact Or.inl (hiff.1.mpr ⟨Int64.not_lt.mp (fun h => hbad (Or.inl h)),
        Int64.not_lt.mp (fun h => hbad (Or.inr h))⟩)

-- Trust anchors without explicit validity metadata always pass `x509_validate_anchor_validity`.
theorem anchor_validity_no_validity (anchor : TrustAnchor) (now_unix : Int64)
    (hno : anchor.has_validity = false) :
    x509_validate_anchor_validity anchor now_unix = Alert.CloseNotify := by
  unfold x509_validate_anchor_validity
  simp [Id.run, pure, Pure.pure, hno]

-- Inverted trust-anchor validity (`has_validity = true ∧ not_before > not_after`) yields `BadCertificate`.
theorem anchor_validity_inverted (anchor : TrustAnchor) (now_unix : Int64)
    (hhas : anchor.has_validity = true) (hinv : anchor.validity_not_before > anchor.validity_not_after) :
    x509_validate_anchor_validity anchor now_unix = Alert.BadCertificate := by
  unfold x509_validate_anchor_validity
  simp [Id.run, pure, Pure.pure, hhas, hinv]

-- Valid trust-anchor validity window: `CloseNotify` iff `not_before ≤ now_unix ≤ not_after`,
-- and `CertificateExpired` otherwise.
theorem anchor_validity_iff (anchor : TrustAnchor) (now_unix : Int64)
    (hhas : anchor.has_validity = true) (hord : anchor.validity_not_before ≤ anchor.validity_not_after) :
    (x509_validate_anchor_validity anchor now_unix = Alert.CloseNotify ↔
      anchor.validity_not_before ≤ now_unix ∧ now_unix ≤ anchor.validity_not_after) ∧
    (x509_validate_anchor_validity anchor now_unix = Alert.CertificateExpired ↔
      now_unix < anchor.validity_not_before ∨ anchor.validity_not_after < now_unix) := by
  unfold x509_validate_anchor_validity
  dsimp only [Id.run, pure, Pure.pure]
  have hninv : ¬(anchor.validity_not_before > anchor.validity_not_after) := Int64.not_lt.mpr hord
  simp only [hhas, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hninv]
  by_cases hbad : now_unix < anchor.validity_not_before ∨ anchor.validity_not_after < now_unix
  · have hb : (decide (now_unix < anchor.validity_not_before) ||
        decide (now_unix > anchor.validity_not_after)) = true := by
      rcases hbad with h1 | h2
      · simp [h1]
      · simp [show now_unix > anchor.validity_not_after from h2]
    simp only [hb, ↓reduceIte]
    have hnot : ¬(anchor.validity_not_before ≤ now_unix ∧ now_unix ≤ anchor.validity_not_after) := by
      rintro ⟨h1, h2⟩
      rcases hbad with hlt | hgt
      · exact Int64.not_le.mpr hlt h1
      · exact Int64.not_le.mpr hgt h2
    exact ⟨⟨(fun h => nomatch h), fun h => absurd h hnot⟩, ⟨fun _ => hbad, fun _ => trivial⟩⟩
  · have hb : (decide (now_unix < anchor.validity_not_before) ||
        decide (now_unix > anchor.validity_not_after)) = false := by
      cases hc : (decide (now_unix < anchor.validity_not_before) ||
          decide (now_unix > anchor.validity_not_after))
      · rfl
      · exfalso; simp only [Bool.or_eq_true, decide_eq_true_eq] at hc; exact hbad hc
    have hgood : anchor.validity_not_before ≤ now_unix ∧ now_unix ≤ anchor.validity_not_after :=
      ⟨Int64.not_lt.mp (fun h => hbad (Or.inl h)), Int64.not_lt.mp (fun h => hbad (Or.inr h))⟩
    simp only [hb, Bool.false_eq_true, ↓reduceIte]
    exact ⟨⟨fun _ => hgood, fun _ => trivial⟩, ⟨(fun h => nomatch h), fun h => absurd h hbad⟩⟩

#guard validate_chain_cert_validity { validity_not_before := 100, validity_not_after := 200 } 150 0 == Alert.CloseNotify
#guard validate_chain_cert_validity { validity_not_before := 200, validity_not_after := 100 } 150 0 == Alert.BadCertificate
#guard validate_chain_cert_validity { validity_not_before := 100, validity_not_after := 200 } 205 10 == Alert.CloseNotify
#guard validate_chain_cert_validity { validity_not_before := 100, validity_not_after := 200 } 205 (-10) == Alert.CertificateExpired
#guard x509_validate_anchor_validity { has_validity := false } 999999 == Alert.CloseNotify
#guard x509_validate_anchor_validity { has_validity := true, validity_not_before := 10, validity_not_after := 20 } 25 == Alert.CertificateExpired

end WingProofs.TlsX509ChainProps

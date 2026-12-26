-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import WingProofs.Gen.TlsPkiCrl

/-!
Pure-kernel formal proofs for `tls/pki_crl_internal.goose` (`WingProofs.Gen.TlsPkiCrl`).

Proves RFC 5280 / RFC 6960 CRL validation invariants:
- `validate_crl_serial_length` accepts `[0x00]`, rejects empty / negative MSB / `> 21`-byte serials.
- `crl_validate_temporal` exact RFC 5280 §5.1.2 temporal partition (`DecodeError` on inverted
  `thisUpdate > nextUpdate`, `CertificateExpired` outside valid window or past `MAX_REVOCATION_AGE_SECS`
  when `nextUpdate` is absent, `CloseNotify` iff valid).
- `crl_serials_equal_canonical` rejects empty serials, strips single leading `0x00` ASN.1 sign padding
  on multi-byte serials, and is symmetric and reflexive on non-empty serials.
-/

namespace WingProofs.TlsPkiCrlProps

open Hiss
open WingProofs.Gen.TlsPkiCrl

-- `validate_crl_serial_length` accepts the canonical zero serial `#[0x00]`.
theorem validate_crl_serial_length_accepts_zero :
    validate_crl_serial_length #[0x00] = .ok true := by
  unfold validate_crl_serial_length sub_sat_i64 sat_mask_u64 ct_select_u64 I64_MIN I64_MAX
  simp only [Id.run, pure, Pure.pure, bind, Except.bind, Except.pure,
    Hiss.shr_u64_nat_eq, Hiss.cast_i64_u64_eq, Hiss.cast_u64_i64_eq]
  decide

-- `validate_crl_serial_length` rejects an empty serial number.
theorem validate_crl_serial_length_rejects_empty :
    validate_crl_serial_length #[] = .ok false := by
  decide

-- `validate_crl_serial_length` rejects any negative two's-complement serial (`MSB = 1`).
theorem validate_crl_serial_length_rejects_negative_msb (s : Array UInt8)
    (hge : 1 ≤ s.size) (hsz : s.size < 2 ^ 63) (hneg : (s[0] &&& 0x80) ≠ 0) :
    validate_crl_serial_length s = .ok false := by
  have hlen : (Hiss.len s).toInt = (s.size : Int) := Hiss.int64_len_toInt s hsz
  have hget0 : Hiss.get s 0 = .ok s[0] := by
    rw [Hiss.get_of_bounds s 0 (by decide) (by change (0 : Int).toNat < _; omega)]; rfl
  have hne0 : s[0] ≠ 0x00 := by
    intro h0; rw [h0] at hneg; exact hneg (by decide)
  have hne0_b : (s[0] == 0x00) = false := beq_false_of_ne hne0
  have hneg_b : ((s[0] &&& 0x80) == 0) = false := beq_false_of_ne hneg
  have hge1_b : decide (Hiss.len s ≥ 1) = true := by
    rw [decide_eq_true_eq]; exact Int64.le_iff_toInt_le.mpr (by rw [hlen]; change (1 : Int) ≤ _; omega)
  have hval : validate_asn1_integer s true = .ok false := by
    unfold validate_asn1_integer
    simp only [hge1_b, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hget0, hne0_b,
      Bool.false_and, bind, Except.bind, pure, Except.pure]
    cases hff : ((s[0] == 0xFF) && decide (Hiss.len s > 1))
    · simp only [Bool.false_eq_true, ↓reduceIte, hneg_b, Bool.not_false]
    · simp only [Bool.and_eq_true, decide_eq_true_eq] at hff
      have hgt1 : 1 < s.size := by
        have := Int64.lt_iff_toInt_lt.mp hff.2; rw [hlen] at this; change (1 : Int) < _ at this; omega
      have hget1 : Hiss.get s 1 = .ok s[1] := by
        rw [Hiss.get_of_bounds s 1 (by decide) (by change (1 : Int).toNat < _; omega)]; rfl
      simp only [↓reduceIte, hget1]
      cases ((s[1] &&& 0x80) != 0)
      · simp only [Bool.false_eq_true, ↓reduceIte, hneg_b, Bool.not_false]
      · rfl
  unfold validate_crl_serial_length
  cases h1 : (Hiss.len s == 1)
  · simp only [Bool.false_eq_true, ↓reduceIte, hval, bind, Except.bind, pure, Except.pure, Bool.not_false]
  · simp only [↓reduceIte, hget0, hne0_b, Bool.false_eq_true, hval, bind, Except.bind, pure, Except.pure, Bool.not_false]

-- `validate_crl_serial_length` rejects any serial longer than 21 bytes (RFC 5280 §4.1.2.2 20-octet cap + sign byte).
theorem validate_crl_serial_length_rejects_over_21 (s : Array UInt8)
    (hge : 22 ≤ s.size) (hsz : s.size < 2 ^ 63) :
    validate_crl_serial_length s = .ok false := by
  have hlen : (Hiss.len s).toInt = (s.size : Int) := Hiss.int64_len_toInt s hsz
  have hget0 : Hiss.get s 0 = .ok s[0] := by
    rw [Hiss.get_of_bounds s 0 (by decide) (by change (0 : Int).toNat < _; omega)]; rfl
  have hget1 : Hiss.get s 1 = .ok s[1] := by
    rw [Hiss.get_of_bounds s 1 (by decide) (by change (1 : Int).toNat < _; omega)]; rfl
  have hne1 : (Hiss.len s == 1) = false := by
    apply beq_false_of_ne; intro h; have := congrArg Int64.toInt h
    rw [hlen] at this; change (s.size : Int) = 1 at this; omega
  have hne1' : (Hiss.len s != 1) = true := by simp [bne, hne1]
  have hge1 : decide (Hiss.len s ≥ 1) = true := by
    rw [decide_eq_true_eq]; exact Int64.le_iff_toInt_le.mpr (by rw [hlen]; change (1 : Int) ≤ _; omega)
  have hgt1 : decide (Hiss.len s > 1) = true := by
    rw [decide_eq_true_eq]; exact Int64.lt_iff_toInt_lt.mpr (by rw [hlen]; change (1 : Int) < _; omega)
  have hgt20 : decide (Hiss.len s ≤ 20) = false := by
    rw [decide_eq_false_iff_not]; intro hle
    have := Int64.le_iff_toInt_le.mp hle; rw [hlen] at this; change _ ≤ (20 : Int) at this; omega
  have hgt21 : decide (Hiss.len s ≤ 21) = false := by
    rw [decide_eq_false_iff_not]; intro hle
    have := Int64.le_iff_toInt_le.mp hle; rw [hlen] at this; change _ ≤ (21 : Int) at this; omega
  have hval : validate_asn1_integer s true = .ok false := by
    unfold validate_asn1_integer
    simp only [hge1, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hget0, hgt1,
      Bool.and_true, hne1', bind, Except.bind, pure, Except.pure]
    cases h0 : (s[0] == 0x00)
    · cases hff : (s[0] == 0xFF)
      · cases ((s[0] &&& 0x80) == 0) <;> simp [hgt20]
      · simp only [hget1]; cases ((s[1] &&& 0x80) != 0)
        · cases ((s[0] &&& 0x80) == 0) <;> simp [hgt20]
        · rfl
    · simp only [hget1]; cases ((s[1] &&& 0x80) == 0)
      · cases ((s[0] &&& 0x80) == 0) <;> simp [hgt21]
      · rfl
  unfold validate_crl_serial_length
  simp [hne1, hval, bind, Except.bind, pure, Except.pure]

-- Inverted CRL temporal window (`has_next = true ∧ this_sec > next_sec`) always returns `DecodeError`.
theorem crl_validate_temporal_inverted (this_sec next_sec now_unix : Int64)
    (hinv : this_sec > next_sec) :
    crl_validate_temporal this_sec next_sec true now_unix = Alert.DecodeError := by
  unfold crl_validate_temporal
  simp [Id.run, pure, Pure.pure, hinv]

-- Valid `nextUpdate` CRL (`this_sec ≤ next_sec`): `CloseNotify` iff `this_sec ≤ now_unix ≤ next_sec`,
-- and `CertificateExpired` otherwise.
theorem crl_validate_temporal_with_next_iff (this_sec next_sec now_unix : Int64)
    (hord : this_sec ≤ next_sec) :
    (crl_validate_temporal this_sec next_sec true now_unix = Alert.CloseNotify ↔
      this_sec ≤ now_unix ∧ now_unix ≤ next_sec) ∧
    (crl_validate_temporal this_sec next_sec true now_unix = Alert.CertificateExpired ↔
      now_unix < this_sec ∨ next_sec < now_unix) := by
  unfold crl_validate_temporal
  dsimp only [Id.run, pure, Pure.pure]
  have hninv : decide (this_sec > next_sec) = false := decide_eq_false (Int64.not_lt.mpr hord)
  simp only [hninv, Bool.and_false, Bool.false_eq_true, ↓reduceIte]
  split
  · next hlt =>
    have hnle : ¬(this_sec ≤ now_unix) := Int64.not_le.mpr hlt
    exact ⟨⟨(fun h => nomatch h), fun h => absurd h.1 hnle⟩, ⟨fun _ => Or.inl hlt, fun _ => rfl⟩⟩
  · next hlt =>
    have hge : this_sec ≤ now_unix := Int64.not_lt.mp hlt
    split
    · next hgt =>
      have hnle : ¬(now_unix ≤ next_sec) := Int64.not_le.mpr hgt
      exact ⟨⟨(fun h => nomatch h), fun h => absurd h.2 hnle⟩, ⟨fun _ => Or.inr hgt, fun _ => rfl⟩⟩
    · next hgt =>
      have hle : now_unix ≤ next_sec := Int64.not_lt.mp hgt
      exact ⟨⟨fun _ => ⟨hge, hle⟩, fun _ => rfl⟩,
        ⟨(fun h => nomatch h), fun h => h.elim (fun h1 => absurd h1 hlt) (fun h2 => absurd h2 hgt)⟩⟩

private theorem crl_age_branch (this_sec now_unix age : Int64) :
    ((if now_unix < this_sec then Alert.CertificateExpired
      else if age > MAX_REVOCATION_AGE_SECS then Alert.CertificateExpired
      else Alert.CloseNotify) = Alert.CloseNotify ↔
      this_sec ≤ now_unix ∧ age ≤ MAX_REVOCATION_AGE_SECS) ∧
    ((if now_unix < this_sec then Alert.CertificateExpired
      else if age > MAX_REVOCATION_AGE_SECS then Alert.CertificateExpired
      else Alert.CloseNotify) = Alert.CertificateExpired ↔
      now_unix < this_sec ∨ MAX_REVOCATION_AGE_SECS < age) := by
  split
  · next hlt =>
    have hnle : ¬(this_sec ≤ now_unix) := Int64.not_le.mpr hlt
    exact ⟨⟨(fun h => nomatch h), fun h => absurd h.1 hnle⟩, ⟨fun _ => Or.inl hlt, fun _ => rfl⟩⟩
  · next hlt =>
    have hge : this_sec ≤ now_unix := Int64.not_lt.mp hlt
    split
    · next hage =>
      have hnle : ¬(age ≤ MAX_REVOCATION_AGE_SECS) := Int64.not_le.mpr hage
      exact ⟨⟨(fun h => nomatch h), fun h => absurd h.2 hnle⟩, ⟨fun _ => Or.inr hage, fun _ => rfl⟩⟩
    · next hage =>
      have hle : age ≤ MAX_REVOCATION_AGE_SECS := Int64.not_lt.mp hage
      exact ⟨⟨fun _ => ⟨hge, hle⟩, fun _ => rfl⟩,
        ⟨(fun h => nomatch h), fun h => h.elim (fun h1 => absurd h1 hlt) (fun h2 => absurd h2 hage)⟩⟩

-- CRL without `nextUpdate`: `CloseNotify` iff `now_unix ≥ this_sec` and age `≤ MAX_REVOCATION_AGE_SECS`.
theorem crl_validate_temporal_without_next_iff (this_sec next_sec now_unix : Int64)
    (has_next : Bool) (hno : has_next = false) :
    (crl_validate_temporal this_sec next_sec has_next now_unix = Alert.CloseNotify ↔
      this_sec ≤ now_unix ∧ sub_sat_i64 now_unix this_sec ≤ MAX_REVOCATION_AGE_SECS) ∧
    (crl_validate_temporal this_sec next_sec has_next now_unix = Alert.CertificateExpired ↔
      now_unix < this_sec ∨ MAX_REVOCATION_AGE_SECS < sub_sat_i64 now_unix this_sec) := by
  unfold crl_validate_temporal
  dsimp only [Id.run, pure, Pure.pure]
  simp only [hno, Bool.false_and, Bool.false_eq_true, ↓reduceIte]
  exact crl_age_branch this_sec now_unix (sub_sat_i64 now_unix this_sec)

-- `crl_validate_temporal` only ever produces `CloseNotify`, `DecodeError`, or `CertificateExpired`.
theorem crl_validate_temporal_alert_range (this_sec next_sec : Int64) (has_next : Bool) (now_unix : Int64) :
    crl_validate_temporal this_sec next_sec has_next now_unix = Alert.CloseNotify ∨
    crl_validate_temporal this_sec next_sec has_next now_unix = Alert.DecodeError ∨
    crl_validate_temporal this_sec next_sec has_next now_unix = Alert.CertificateExpired := by
  cases hnext : has_next
  · by_cases h : this_sec ≤ now_unix ∧ sub_sat_i64 now_unix this_sec ≤ MAX_REVOCATION_AGE_SECS
    · exact Or.inl ((crl_validate_temporal_without_next_iff this_sec next_sec now_unix false rfl).1.mpr h)
    · have h2 : now_unix < this_sec ∨ MAX_REVOCATION_AGE_SECS < sub_sat_i64 now_unix this_sec := by
        by_cases h1 : now_unix < this_sec
        · exact Or.inl h1
        · right; by_cases hlt : MAX_REVOCATION_AGE_SECS < sub_sat_i64 now_unix this_sec
          · exact hlt
          · exact absurd ⟨Int64.not_lt.mp h1, Int64.not_lt.mp hlt⟩ h
      exact Or.inr (Or.inr ((crl_validate_temporal_without_next_iff this_sec next_sec now_unix false rfl).2.mpr h2))
  · by_cases hinv : this_sec > next_sec
    · exact Or.inr (Or.inl (crl_validate_temporal_inverted this_sec next_sec now_unix hinv))
    · have hord : this_sec ≤ next_sec := Int64.not_lt.mp hinv
      by_cases h : this_sec ≤ now_unix ∧ now_unix ≤ next_sec
      · exact Or.inl ((crl_validate_temporal_with_next_iff this_sec next_sec now_unix hord).1.mpr h)
      · have h2 : now_unix < this_sec ∨ next_sec < now_unix := by
          by_cases h1 : now_unix < this_sec
          · exact Or.inl h1
          · right; by_cases hgt : next_sec < now_unix
            · exact hgt
            · exact absurd ⟨Int64.not_lt.mp h1, Int64.not_lt.mp hgt⟩ h
        exact Or.inr (Or.inr ((crl_validate_temporal_with_next_iff this_sec next_sec now_unix hord).2.mpr h2))

private def stripSerial (a : Array UInt8) : Array UInt8 :=
  if h : 1 < a.size then
    if a[0] == 0x00 then a.extract 1 a.size else a
  else a

private theorem crl_serials_eq_strip (a b : Array UInt8)
    (ha : a.size < 2 ^ 63) (hb : b.size < 2 ^ 63) :
    crl_serials_equal_canonical a b =
      .ok (decide (0 < (stripSerial a).size) && (stripSerial a == stripSerial b)) := by
  have hlena : (Hiss.len a).toInt = (a.size : Int) := Hiss.int64_len_toInt a ha
  have hlenb : (Hiss.len b).toInt = (b.size : Int) := Hiss.int64_len_toInt b hb
  have hssa : (stripSerial a).size < 2 ^ 63 := by
    unfold stripSerial; split
    · split
      · simp only [Array.size_extract]; omega
      · exact ha
    · exact ha
  have hlen_sa : (Hiss.len (stripSerial a)).toInt = ((stripSerial a).size : Int) :=
    Hiss.int64_len_toInt (stripSerial a) hssa
  have hpos_eq : decide (Hiss.len (stripSerial a) > 0) = decide (0 < (stripSerial a).size) := by
    by_cases hp : 0 < (stripSerial a).size
    · have ht : Hiss.len (stripSerial a) > 0 := Int64.lt_iff_toInt_lt.mpr (by rw [hlen_sa]; change (0 : Int) < _; omega)
      simp [hp, ht]
    · have hf : ¬(Hiss.len (stripSerial a) > 0) := by
        intro h; have := Int64.lt_iff_toInt_lt.mp h; rw [hlen_sa] at this; change (0 : Int) < _ at this; omega
      simp [hp, hf]
  have hfinish : ∀ sa sb : Array UInt8, sa = stripSerial a → sb = stripSerial b →
      (Except.ok (decide (Hiss.len sa > 0) && (sa == sb)) : Res Bool) =
      .ok (decide (0 < (stripSerial a).size) && (stripSerial a == stripSerial b)) := by
    rintro _ _ rfl rfl; rw [hpos_eq]
  unfold crl_serials_equal_canonical
  by_cases ha1 : 1 < a.size
  · have ha_gt : Hiss.len a > 1 := Int64.lt_iff_toInt_lt.mpr (by rw [hlena]; change (1 : Int) < _; omega)
    have ha_get0 : Hiss.get a 0 = .ok a[0] := by
      rw [Hiss.get_of_bounds a 0 (by decide) (by change (0 : Int).toNat < _; omega)]; rfl
    have ha_slice : Hiss.slice a 1 (Hiss.len a) = .ok (a.extract 1 a.size) := by
      have h1v : (1 : Int64).toInt = 1 := rfl
      rw [Hiss.slice_of_bounds a 1 (Hiss.len a) (by omega) (by omega) (by omega)]
      simp [h1v, hlena]
    by_cases hb1 : 1 < b.size
    · have hb_gt : Hiss.len b > 1 := Int64.lt_iff_toInt_lt.mpr (by rw [hlenb]; change (1 : Int) < _; omega)
      have hb_get0 : Hiss.get b 0 = .ok b[0] := by
        rw [Hiss.get_of_bounds b 0 (by decide) (by change (0 : Int).toNat < _; omega)]; rfl
      have hb_slice : Hiss.slice b 1 (Hiss.len b) = .ok (b.extract 1 b.size) := by
        have h1v : (1 : Int64).toInt = 1 := rfl
        rw [Hiss.slice_of_bounds b 1 (Hiss.len b) (by omega) (by omega) (by omega)]
        simp [h1v, hlenb]
      simp only [ha_gt, ↓reduceIte, ha_get0, bind, Except.bind, pure, Except.pure]
      cases ha0 : (a[0] == 0x00) <;>
        simp only [Bool.false_eq_true, ↓reduceIte, ha_slice, hb_gt, hb_get0] <;>
        cases hb0 : (b[0] == 0x00) <;>
        simp only [Bool.false_eq_true, ↓reduceIte, hb_slice] <;>
        exact hfinish _ _ (by simp [stripSerial, ha1, ha0]) (by simp [stripSerial, hb1, hb0])
    · have hb_ngt : ¬(Hiss.len b > 1) := by
        intro h; have := Int64.lt_iff_toInt_lt.mp h; rw [hlenb] at this; change (1 : Int) < _ at this; omega
      simp only [ha_gt, ↓reduceIte, ha_get0, bind, Except.bind, pure, Except.pure]
      cases ha0 : (a[0] == 0x00) <;>
        simp only [Bool.false_eq_true, ↓reduceIte, ha_slice, hb_ngt] <;>
        exact hfinish _ _ (by simp [stripSerial, ha1, ha0]) (by simp [stripSerial, hb1])
  · have ha_ngt : ¬(Hiss.len a > 1) := by
      intro h; have := Int64.lt_iff_toInt_lt.mp h; rw [hlena] at this; change (1 : Int) < _ at this; omega
    by_cases hb1 : 1 < b.size
    · have hb_gt : Hiss.len b > 1 := Int64.lt_iff_toInt_lt.mpr (by rw [hlenb]; change (1 : Int) < _; omega)
      have hb_get0 : Hiss.get b 0 = .ok b[0] := by
        rw [Hiss.get_of_bounds b 0 (by decide) (by change (0 : Int).toNat < _; omega)]; rfl
      have hb_slice : Hiss.slice b 1 (Hiss.len b) = .ok (b.extract 1 b.size) := by
        have h1v : (1 : Int64).toInt = 1 := rfl
        rw [Hiss.slice_of_bounds b 1 (Hiss.len b) (by omega) (by omega) (by omega)]
        simp [h1v, hlenb]
      simp only [ha_ngt, Bool.false_eq_true, ↓reduceIte, hb_gt, hb_get0, bind, Except.bind, pure, Except.pure]
      cases hb0 : (b[0] == 0x00) <;>
        simp only [Bool.false_eq_true, ↓reduceIte, hb_slice] <;>
        exact hfinish _ _ (by simp [stripSerial, ha1]) (by simp [stripSerial, hb1, hb0])
    · have hb_ngt : ¬(Hiss.len b > 1) := by
        intro h; have := Int64.lt_iff_toInt_lt.mp h; rw [hlenb] at this; change (1 : Int) < _ at this; omega
      simp only [ha_ngt, hb_ngt, Bool.false_eq_true, ↓reduceIte, bind, Except.bind, pure, Except.pure]
      exact hfinish _ _ (by simp [stripSerial, ha1]) (by simp [stripSerial, hb1])

-- `crl_serials_equal_canonical` rejects any comparison involving an empty serial.
theorem crl_serials_equal_canonical_rejects_empty (b : Array UInt8) (hb : b.size < 2 ^ 63) :
    crl_serials_equal_canonical #[] b = .ok false := by
  rw [crl_serials_eq_strip #[] b (by decide) hb]
  simp [stripSerial]

-- `crl_serials_equal_canonical` is symmetric for all valid arrays.
theorem crl_serials_equal_canonical_symm (a b : Array UInt8)
    (ha : a.size < 2 ^ 63) (hb : b.size < 2 ^ 63) :
    crl_serials_equal_canonical a b = crl_serials_equal_canonical b a := by
  rw [crl_serials_eq_strip a b ha hb, crl_serials_eq_strip b a hb ha]
  congr 1
  by_cases heq : stripSerial a = stripSerial b
  · rw [heq]
  · have hne1 : (stripSerial a == stripSerial b) = false := beq_false_of_ne heq
    have hne2 : (stripSerial b == stripSerial a) = false := beq_false_of_ne (Ne.symm heq)
    simp [hne1, hne2]

-- `crl_serials_equal_canonical` is reflexive on all non-empty serials.
theorem crl_serials_equal_canonical_refl (a : Array UInt8)
    (hge : 1 ≤ a.size) (ha : a.size < 2 ^ 63) :
    crl_serials_equal_canonical a a = .ok true := by
  rw [crl_serials_eq_strip a a ha ha]
  have hpos : 0 < (stripSerial a).size := by
    unfold stripSerial; split
    · split
      · simp only [Array.size_extract]; omega
      · omega
    · omega
  simp [hpos]

#guard crl_validate_temporal 100 200 true 150 == Alert.CloseNotify
#guard crl_validate_temporal 200 100 true 150 == Alert.DecodeError
#guard crl_validate_temporal 100 200 true 99 == Alert.CertificateExpired
#guard crl_validate_temporal 100 200 true 201 == Alert.CertificateExpired
#guard crl_serials_equal_canonical #[0x00, 0x80, 0x01] #[0x80, 0x01] == .ok true
#guard crl_serials_equal_canonical #[0x00] #[0x00] == .ok true
#guard crl_serials_equal_canonical #[] #[] == .ok false

end WingProofs.TlsPkiCrlProps

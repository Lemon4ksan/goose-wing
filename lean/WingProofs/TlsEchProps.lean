-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import WingProofs.Gen.TlsEch

/-!
Pure-kernel formal proofs for `tls/ech_internal.goose` (`WingProofs.Gen.TlsEch`).

Proves RFC 9849 Encrypted Client Hello (ECH) validation invariants:
- `is_valid_dns_char` exact character class `[A-Za-z0-9.-]`.
- `validate_ech_dns_label` length bounds `[1, 63]`, no leading/trailing `-`, and character predicate.
- `validate_ech_public_name_bytes` length bounds `[1, 253]`.
- `is_supported_ech_cipher` exact HPKE suite characterization (`HKDF-SHA256` with AES-128-GCM or ChaCha20-Poly1305).
- `ech_config_allows_cipher` exact membership iff over `config.cipher_suites`.
- `calc_ech_padding_len` non-negativity for all inputs and exact `max_name_len + 9` when `real_sni_len = 0`.
-/

namespace WingProofs.TlsEchProps

open Hiss
open WingProofs.Gen.TlsEch

private theorem u8_forall_fin (p : UInt8 → Bool)
    (h : ∀ hi : Fin 16, ∀ lo : Fin 16, p (UInt8.ofNat (hi.val * 16 + lo.val)) = true)
    (b : UInt8) : p b = true := by
  have hlt : b.toNat < 256 := b.toBitVec.isLt
  have hb : UInt8.ofNat ((b.toNat / 16) * 16 + b.toNat % 16) = b := by
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change ((b.toNat / 16) * 16 + b.toNat % 16) % 256 = b.toNat
    rw [show (b.toNat / 16) * 16 + b.toNat % 16 = b.toNat by omega, Nat.mod_eq_of_lt hlt]
  rw [← hb]; exact h ⟨b.toNat / 16, by omega⟩ ⟨b.toNat % 16, by omega⟩

-- `is_valid_dns_char` accepts strictly `[A-Za-z0-9.-]`.
theorem is_valid_dns_char_iff (b : UInt8) :
    is_valid_dns_char b = true ↔
      (97 ≤ b.toNat ∧ b.toNat ≤ 122) ∨ (65 ≤ b.toNat ∧ b.toNat ≤ 90) ∨
      (48 ≤ b.toNat ∧ b.toNat ≤ 57) ∨ b = 45 ∨ b = 46 := by
  have h := u8_forall_fin (fun x =>
    is_valid_dns_char x ==
      (((97 ≤ x.toNat) && (x.toNat ≤ 122)) || ((65 ≤ x.toNat) && (x.toNat ≤ 90)) ||
       ((48 ≤ x.toNat) && (x.toNat ≤ 57)) || (x == 45) || (x == 46))) (by decide) b
  rw [beq_iff_eq.mp h]
  simp [Bool.or_eq_true, Bool.and_eq_true, beq_iff_eq, or_assoc]

-- `validate_ech_dns_label` rejects empty labels and labels longer than 63 octets (RFC 1035 / RFC 9849).
theorem validate_ech_dns_label_rejects_bad_len (label : Array UInt8)
    (hsz : label.size < 2 ^ 63) (hbad : label.size = 0 ∨ 64 ≤ label.size) :
    validate_ech_dns_label label = .ok false := by
  unfold validate_ech_dns_label
  have hlen : (Hiss.len label).toInt = (label.size : Int) := Hiss.int64_len_toInt label hsz
  have hnot : (decide (Hiss.len label ≥ 1) && decide (Hiss.len label ≤ 63)) = false := by
    cases hc : (decide (Hiss.len label ≥ 1) && decide (Hiss.len label ≤ 63))
    · rfl
    · exfalso; simp only [Bool.and_eq_true, decide_eq_true_eq] at hc
      have h1 := Int64.le_iff_toInt_le.mp hc.1
      have h2 := Int64.le_iff_toInt_le.mp hc.2
      have h1v : (1 : Int64).toInt = 1 := rfl
      have h63v : (63 : Int64).toInt = 63 := rfl
      omega
  simp [hnot, pure, Except.pure]

-- `validate_ech_dns_label` rejects labels starting or ending with `-` (0x2D).
theorem validate_ech_dns_label_rejects_edge_hyphens (label : Array UInt8)
    (hge : 1 ≤ label.size) (hle : label.size ≤ 63)
    (hhyp : label[0] = 45 ∨ label[label.size - 1] = 45) :
    validate_ech_dns_label label = .ok false := by
  unfold validate_ech_dns_label
  have hsz : label.size < 2 ^ 63 := by omega
  have hlen : (Hiss.len label).toInt = (label.size : Int) := Hiss.int64_len_toInt label hsz
  have h1v : (1 : Int64).toInt = 1 := rfl
  have h63v : (63 : Int64).toInt = 63 := rfl
  have hok_len : (decide (Hiss.len label ≥ 1) && decide (Hiss.len label ≤ 63)) = true := by
    simp only [Bool.and_eq_true, decide_eq_true_eq]
    exact ⟨Int64.le_iff_toInt_le.mpr (by omega), Int64.le_iff_toInt_le.mpr (by omega)⟩
  have hget0 : Hiss.get label 0 = .ok label[0] := by
    rw [Hiss.get_of_bounds label 0 (by decide) (by change (0 : Int).toNat < _; omega)]; rfl
  have hlast_i : (Hiss.len label - 1).toInt = ((label.size - 1 : Nat) : Int) := by
    rw [Int64.toInt_sub]; change ((Hiss.len label).toInt - (1 : Int64).toInt).bmod (2 ^ 64) = _
    rw [hlen, h1v, Int.bmod_eq_of_le (by omega) (by omega)]; omega
  have hlast_nat : (Hiss.len label - 1).toInt.toNat = label.size - 1 := by omega
  have hget_last : Hiss.get label (Hiss.len label - 1) = .ok label[label.size - 1] := by
    rw [Hiss.get_of_bounds label (Hiss.len label - 1) (by omega) (by omega)]
    exact congrArg Except.ok (by simp only [hlast_nat])
  rcases hhyp with h0 | hl
  · simp [hok_len, hget0, h0, bind, Except.bind, pure, Except.pure]
  · cases h0eq : (label[0] != 45)
    · simp [hok_len, hget0, h0eq, bind, Except.bind, pure, Except.pure]
    · simp [hok_len, hget0, h0eq, hget_last, hl, bind, Except.bind, pure, Except.pure]

private theorem validate_dns_loop_exact (l : List UInt8) :
    (do
      for b in l do
        if !(is_valid_dns_char b) then
          return false
      return true : Res Bool) =
    .ok (decide (∀ b ∈ l, is_valid_dns_char b = true)) := by
  induction l with
  | nil => simp [List.forIn_nil, bind, Except.bind, pure, Except.pure]
  | cons x xs ih =>
    cases hx : is_valid_dns_char x
    · have hnot : ¬(∀ b ∈ x :: xs, is_valid_dns_char b = true) := by
        intro hall; have := hall x (List.mem_cons_self ..); rw [hx] at this; exact Bool.noConfusion this
      simp only [List.forIn_cons, hx, Bool.not_false, ↓reduceIte, bind, Except.bind, pure, Except.pure,
        decide_eq_false hnot]
    · have heq : (∀ b ∈ x :: xs, is_valid_dns_char b = true) ↔ (∀ b ∈ xs, is_valid_dns_char b = true) := by
        constructor
        · intro hall b hb; exact hall b (List.mem_cons_of_mem x hb)
        · intro hall b hb; rcases List.mem_cons.mp hb with rfl | hmem
          · exact hx
          · exact hall b hmem
      have hstep :
          (do
            for b in x :: xs do
              if !(is_valid_dns_char b) then
                return false
            return true : Res Bool) =
          (do
            for b in xs do
              if !(is_valid_dns_char b) then
                return false
            return true : Res Bool) := by
        simp only [List.forIn_cons, hx, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
          bind, Except.bind, pure, Except.pure]
      rw [hstep, ih]
      congr 1
      by_cases hxs : ∀ b ∈ xs, is_valid_dns_char b = true
      · exact (decide_eq_true hxs).trans (decide_eq_true (heq.mpr hxs)).symm
      · exact (decide_eq_false hxs).trans (decide_eq_false (fun h => hxs (heq.mp h))).symm

-- Exact character-validity iff for non-hyphen-edged labels of length `1..63`.
theorem validate_ech_dns_label_valid_iff (label : Array UInt8)
    (hge : 1 ≤ label.size) (hle : label.size ≤ 63)
    (h0 : label[0] ≠ 45) (hl : label[label.size - 1] ≠ 45) :
    validate_ech_dns_label label = .ok (decide (∀ b ∈ label.toList, is_valid_dns_char b = true)) := by
  unfold validate_ech_dns_label
  have hsz : label.size < 2 ^ 63 := by omega
  have hlen : (Hiss.len label).toInt = (label.size : Int) := Hiss.int64_len_toInt label hsz
  have h1v : (1 : Int64).toInt = 1 := rfl
  have h63v : (63 : Int64).toInt = 63 := rfl
  have hok_len : (decide (Hiss.len label ≥ 1) && decide (Hiss.len label ≤ 63)) = true := by
    simp only [Bool.and_eq_true, decide_eq_true_eq]
    exact ⟨Int64.le_iff_toInt_le.mpr (by omega), Int64.le_iff_toInt_le.mpr (by omega)⟩
  have hget0 : Hiss.get label 0 = .ok label[0] := by
    rw [Hiss.get_of_bounds label 0 (by decide) (by change (0 : Int).toNat < _; omega)]; rfl
  have hlast_i : (Hiss.len label - 1).toInt = ((label.size - 1 : Nat) : Int) := by
    rw [Int64.toInt_sub]; change ((Hiss.len label).toInt - (1 : Int64).toInt).bmod (2 ^ 64) = _
    rw [hlen, h1v, Int.bmod_eq_of_le (by omega) (by omega)]; omega
  have hlast_nat : (Hiss.len label - 1).toInt.toNat = label.size - 1 := by omega
  have hget_last : Hiss.get label (Hiss.len label - 1) = .ok label[label.size - 1] := by
    rw [Hiss.get_of_bounds label (Hiss.len label - 1) (by omega) (by omega)]
    exact congrArg Except.ok (by simp only [hlast_nat])
  have h0b : (label[0] != 45) = true := bne_iff_ne.mpr h0
  have hlb : (label[label.size - 1] != 45) = true := bne_iff_ne.mpr hl
  simp only [hok_len, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hget0, h0b, hget_last, hlb,
    bind, Except.bind, pure, Except.pure]
  rw [← Array.forIn_toList (m := Res)]
  exact validate_dns_loop_exact label.toList

-- `validate_ech_public_name_bytes` rejects empty and `> 253`-octet DNS names (RFC 1035 / RFC 9849).
theorem validate_ech_public_name_rejects_bad_len (pub_raw : Array UInt8)
    (hsz : pub_raw.size < 2 ^ 63) (hbad : pub_raw.size = 0 ∨ 254 ≤ pub_raw.size) :
    validate_ech_public_name_bytes pub_raw = .ok false := by
  unfold validate_ech_public_name_bytes
  have hlen : (Hiss.len pub_raw).toInt = (pub_raw.size : Int) := Hiss.int64_len_toInt pub_raw hsz
  have hnot : (decide (Hiss.len pub_raw ≥ 1) && decide (Hiss.len pub_raw ≤ 253)) = false := by
    cases hc : (decide (Hiss.len pub_raw ≥ 1) && decide (Hiss.len pub_raw ≤ 253))
    · rfl
    · exfalso; simp only [Bool.and_eq_true, decide_eq_true_eq] at hc
      have h1 := Int64.le_iff_toInt_le.mp hc.1
      have h2 := Int64.le_iff_toInt_le.mp hc.2
      have h1v : (1 : Int64).toInt = 1 := rfl
      have h253v : (253 : Int64).toInt = 253 := rfl
      omega
  simp [hnot, pure, Except.pure]

-- `is_supported_ech_cipher` accepts strictly `(HKDF-SHA256, AES-128-GCM | ChaCha20-Poly1305)`.
theorem is_supported_ech_cipher_iff (cs : EchCipherSuite) :
    is_supported_ech_cipher cs = true ↔
      cs.kdf_id = HPKE_KDF_HKDF_SHA256 ∧
      (cs.aead_id = HPKE_AEAD_AES_128_GCM ∨ cs.aead_id = HPKE_AEAD_CHACHA20_POLY1305) := by
  unfold is_supported_ech_cipher
  dsimp only [Id.run, pure, Pure.pure]
  by_cases hk : cs.kdf_id = HPKE_KDF_HKDF_SHA256
  · simp [hk]
  · simp [hk]

private theorem ech_allows_list_iff (l : List EchCipherSuite) (cs : EchCipherSuite) :
    (Id.run do
      for cand in l do
        if (cand.kdf_id == cs.kdf_id) && (cand.aead_id == cs.aead_id) then
          return true
      return false) = true ↔ ∃ cand ∈ l, cand = cs := by
  induction l with
  | nil => simp [Id.run, List.forIn_nil, bind, pure, Pure.pure]
  | cons x xs ih =>
    by_cases heq : x = cs
    · subst heq
      have hlhs : (Id.run do
        for cand in x :: xs do
          if (cand.kdf_id == x.kdf_id) && (cand.aead_id == x.aead_id) then
            return true
        return false) = true := by
        simp [Id.run, List.forIn_cons, bind, pure, Pure.pure]
      rw [hlhs]
      exact ⟨fun _ => ⟨x, List.mem_cons_self .., rfl⟩, fun _ => rfl⟩
    · have hcond : ((x.kdf_id == cs.kdf_id) && (x.aead_id == cs.aead_id)) = false := by
        cases hc : ((x.kdf_id == cs.kdf_id) && (x.aead_id == cs.aead_id))
        · rfl
        · exfalso; simp only [Bool.and_eq_true, beq_iff_eq] at hc
          cases x; cases cs; simp only at hc; exact heq (by rw [hc.1, hc.2])
      have hlhs : (Id.run do
        for cand in x :: xs do
          if (cand.kdf_id == cs.kdf_id) && (cand.aead_id == cs.aead_id) then
            return true
        return false) = (Id.run do
        for cand in xs do
          if (cand.kdf_id == cs.kdf_id) && (cand.aead_id == cs.aead_id) then
            return true
        return false) := by
        simp only [Id.run, List.forIn_cons, hcond, Bool.false_eq_true, ↓reduceIte, bind, pure, Pure.pure]
      rw [hlhs, ih]
      constructor
      · rintro ⟨cand, hmem, hcand⟩; exact ⟨cand, List.mem_cons_of_mem x hmem, hcand⟩
      · rintro ⟨cand, hmem, hcand⟩
        rcases List.mem_cons.mp hmem with rfl | htail
        · exact absurd hcand heq
        · exact ⟨cand, htail, hcand⟩

-- `ech_config_allows_cipher` returns `true` iff `cs` appears in `config.cipher_suites`.
theorem ech_config_allows_cipher_iff (config : EchConfig) (cs : EchCipherSuite) :
    ech_config_allows_cipher config cs = true ↔ ∃ cand ∈ config.cipher_suites.toList, cand = cs := by
  unfold ech_config_allows_cipher
  rw [← Array.forIn_toList (m := Id)]
  exact ech_allows_list_iff config.cipher_suites.toList cs

-- When `real_sni_len = 0`, `calc_ech_padding_len` returns `max_name_len + 9` exactly (no overflow for `UInt8`).
theorem calc_ech_padding_len_zero_sni (max_name_len : UInt8) :
    calc_ech_padding_len max_name_len 0 = Int64.ofNat (max_name_len.toNat + 9) := by
  have h := u8_forall_fin (fun m =>
    calc_ech_padding_len m 0 == Int64.ofNat (m.toNat + 9)) (by
      intro hi lo
      unfold calc_ech_padding_len add_sat_i64 sat_mask_u64 ct_select_u64 I64_MIN I64_MAX
      simp only [Id.run, pure, Pure.pure, Hiss.shr_u64_nat_eq, Hiss.cast_u8_i64_eq,
        Hiss.cast_i64_u64_eq, Hiss.cast_u64_i64_eq]
      revert hi lo
      decide) max_name_len
  exact beq_iff_eq.mp h

-- `calc_ech_padding_len` NEVER returns a negative padding length for any `max_name_len` and `real_sni_len`.
theorem calc_ech_padding_len_nonneg (max_name_len : UInt8) (real_sni_len : Int64) :
    0 ≤ (calc_ech_padding_len max_name_len real_sni_len).toInt := by
  by_cases h0 : real_sni_len = 0
  · subst h0
    rw [calc_ech_padding_len_zero_sni]
    have hlt : max_name_len.toNat < 256 := max_name_len.toBitVec.isLt
    change (BitVec.ofNat 64 (max_name_len.toNat + 9)).toInt ≥ 0
    rw [BitVec.toInt_eq_toNat_cond]
    simp only [BitVec.toNat_ofNat]
    have hmod : (max_name_len.toNat + 9) % 2 ^ 64 = max_name_len.toNat + 9 := Nat.mod_eq_of_lt (by omega)
    rw [hmod]
    split <;> omega
  · unfold calc_ech_padding_len
    dsimp only [Id.run, pure, Pure.pure]
    have hbeq : (real_sni_len == 0) = false := beq_false_of_ne h0
    simp only [hbeq, Bool.false_eq_true, ↓reduceIte, Hiss.max]
    split
    · next h =>
      have := Int64.lt_iff_toInt_lt.mp h
      change (0 : Int) < _ at this; omega
    · exact Int.le_refl 0

#guard is_supported_ech_cipher { kdf_id := 0x0001, aead_id := 0x0001 } == true
#guard is_supported_ech_cipher { kdf_id := 0x0001, aead_id := 0x0003 } == true
#guard is_supported_ech_cipher { kdf_id := 0x0001, aead_id := 0x0002 } == false
#guard validate_ech_public_name_bytes "public.example.com".toUTF8.data == .ok true
#guard validate_ech_public_name_bytes "bad.123".toUTF8.data == .ok false
#guard validate_ech_public_name_bytes "bad.0x7f".toUTF8.data == .ok false
#guard validate_ech_public_name_bytes "-bad.example".toUTF8.data == .ok false
#guard calc_ech_padding_len 64 0 == 73
#guard calc_ech_padding_len 64 20 == 44
#guard calc_ech_padding_len 64 100 == 0

end WingProofs.TlsEchProps
